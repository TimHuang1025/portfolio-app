"use strict";
/*
 * Portfolio phone app: the public part.
 *
 * This page holds no data and no app code. With the user's GitHub key it reads
 * the private repo portfolio-data, decrypts the app (page, styles, script) and
 * a snapshot of every read the app makes, and runs the app unchanged. Every
 * other call is encrypted, written to the repo's inbox, run by the Mac, and the
 * answer comes back the same way. See phone/relay.py for the other side.
 */
(() => {
  const OWNER = "TimHuang1025", REPO = "portfolio-data";
  const TEST = new URLSearchParams(location.search).get("branches") === "test";
  const SUFFIX = TEST ? "-test" : "";
  const B_STATE = "state" + SUFFIX, B_INBOX = "inbox" + SUFFIX;
  const API = `https://api.github.com/repos/${OWNER}/${REPO}`;
  const WAIT_MS = 90000;          // the Mac refuses writes older than 45 s, so 90 s of silence = not done
  const SYNC_SLOW_MS = 20000;
  const POLL_MS = 1200;
  const RESYNC_AFTER_MS = 180000;
  const LS_TOKEN = "pm.token" + SUFFIX, LS_ABANDONED = "pm.abandoned" + SUFFIX;
  const DB_KEY = "key" + SUFFIX, DB_CACHE = "cache" + SUFFIX;
  const TOKEN_URL = "https://github.com/settings/personal-access-tokens/new?" + new URLSearchParams({
    name: "Portfolio phone", description: "Portfolio 手机 App：只读写 portfolio-data", expires_in: "none", contents: "write" });

  const $ = s => document.querySelector(s);
  const te = new TextEncoder(), td = new TextDecoder();
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const esc = v => String(v ?? "").replace(/[&<>'"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[c]));
  const fail = (kind, message) => Object.assign(new Error(message), { kind });
  const hex = bytes => [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");
  const randomId = () => hex(crypto.getRandomValues(new Uint8Array(16)));

  const S = {
    token: null, key: null, keyId: null, crypto: null,
    ref: null, etag: null, files: {}, pulling: null,
    app: null, snap: null, resp: {}, newApp: false,
    waiters: new Map(), pumping: false, writes: 0,
    started: false, busy: 0, busyText: "", sync: "idle", lastSync: 0, rerenderWanted: false,
  };

  /* ---------------------------------------------------------- storage */
  const idb = (() => {
    let opened;
    const open = () => opened ||= new Promise((resolve, reject) => {
      const r = indexedDB.open("portfolio-phone", 1);
      r.onupgradeneeded = () => r.result.createObjectStore("kv");
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    const run = async (mode, fn) => {
      const db = await open();
      return new Promise((resolve, reject) => {
        const t = db.transaction("kv", mode), req = fn(t.objectStore("kv"));
        t.oncomplete = () => resolve(req.result);
        t.onerror = t.onabort = () => reject(t.error);
      });
    };
    return {
      get: k => run("readonly", s => s.get(k)),
      set: (k, v) => run("readwrite", s => s.put(v, k)),
      del: k => run("readwrite", s => s.delete(k)),
    };
  })();

  /* ---------------------------------------------------------- bytes */
  const b64 = {
    enc(u8) { let s = ""; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); },
    dec(s) { const bin = atob(s), u8 = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i); return u8; },
  };
  const pipe = async (bytes, stream) => new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(stream)).arrayBuffer());
  const gzip = bytes => pipe(bytes, new CompressionStream("gzip"));
  const gunzip = bytes => pipe(bytes, new DecompressionStream("gzip"));

  /* ---------------------------------------------------------- crypto (same format as relay.py) */
  async function deriveRaw(password, saltB64, iterations) {
    const base = await crypto.subtle.importKey("raw", te.encode(password), "PBKDF2", false, ["deriveBits"]);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: b64.dec(saltB64), iterations }, base, 256));
  }
  const keyIdOf = async raw => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", raw)).slice(0, 8));
  async function seal(name, obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plain = await gzip(te.encode(JSON.stringify(obj)));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: te.encode("pm1:" + name) }, S.key, plain));
    const out = new Uint8Array(13 + ct.length);
    out[0] = 1; out.set(iv, 1); out.set(ct, 13);
    return out;
  }
  async function unseal(name, blob) {
    if (blob[0] !== 1) throw fail("format", "数据格式不对");
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(1, 13), additionalData: te.encode("pm1:" + name) }, S.key, blob.subarray(13));
    return JSON.parse(td.decode(await gunzip(new Uint8Array(plain))));
  }

  /* ---------------------------------------------------------- GitHub */
  async function gh(path, { method = "GET", body = null, accept = "application/vnd.github+json", etag = null } = {}) {
    const headers = { Authorization: `Bearer ${S.token}`, Accept: accept, "X-GitHub-Api-Version": "2022-11-28" };
    if (etag) headers["If-None-Match"] = etag;
    if (body) headers["Content-Type"] = "application/json";
    let r;
    try { r = await fetch(API + path, { method, headers, cache: "no-store", body: body ? JSON.stringify(body) : undefined }); }
    catch { throw fail("offline", "连不上 GitHub，请检查网络"); }
    if (r.status === 401) throw fail("token", "钥匙无效或已经过期，请换一把");
    if (r.status === 403 && r.headers.get("X-RateLimit-Remaining") === "0") throw fail("github", "GitHub 暂时限制了请求，请过几分钟再试");
    if (r.status === 403) throw fail("token", "这把钥匙没有读写 portfolio-data 的权限");
    return r;
  }
  async function checkRepo() {
    const r = await gh("");
    if (r.status === 404) throw fail("token", "这把钥匙看不到 portfolio-data：建钥匙时要在 Repository access 里选它");
    if (!r.ok) throw fail("github", `GitHub 出错（${r.status}）`);
  }

  function pull() { return S.pulling ||= doPull().finally(() => { S.pulling = null; }); }
  async function doPull() {
    const r = await gh(`/git/ref/heads/${B_STATE}`, { etag: S.etag });
    if (r.status === 304) return false;
    if (r.status === 404) { await checkRepo(); throw fail("missing", "Mac 还没有准备好数据，请确认 Mac 开着"); }
    if (!r.ok) throw fail("github", `GitHub 出错（${r.status}）`);
    const sha = (await r.json()).object.sha, etag = r.headers.get("ETag");
    if (sha === S.ref) { S.etag = etag; return false; }
    const tr = await gh(`/git/trees/${sha}`);
    if (!tr.ok) throw fail("github", `GitHub 出错（${tr.status}）`);
    const files = {};
    for (const e of (await tr.json()).tree) if (e.type === "blob") files[e.path] = e.sha;
    const fetched = {};
    await Promise.all(Object.entries(files).map(async ([name, blobSha]) => {
      if (S.files[name]?.sha === blobSha) return;
      const br = await gh(`/git/blobs/${blobSha}`, { accept: "application/vnd.github.raw" });
      if (!br.ok) throw fail("github", `GitHub 出错（${br.status}）`);
      fetched[name] = { sha: blobSha, data: new Uint8Array(await br.arrayBuffer()) };
    }));
    for (const name of Object.keys(S.files)) if (!(name in files)) delete S.files[name];
    Object.assign(S.files, fetched);
    S.ref = sha; S.etag = etag;
    await absorb(Object.keys(fetched));
    saveCache();
    if (S.started && Object.keys(fetched).length) window.dispatchEvent(new CustomEvent("pm-files", { detail: Object.keys(fetched) }));
    return true;
  }
  // Other encrypted files on the state branch, for the app (chat.bin, ct-<id>.bin): opened on request.
  const opened = new Map();
  async function read(name) {
    if (!/^[a-z0-9-]{1,48}$/.test(name) || !S.key) return null;
    const file = S.files[name + ".bin"];
    if (!file) return null;
    const hit = opened.get(name);
    if (hit?.sha === file.sha) return hit.value;
    const value = await unseal(name, file.data);
    opened.set(name, { sha: file.sha, value });
    return value;
  }
  // While the app waits for something slow (Claude's answer), look at GitHub every `ms` (0 = stop).
  let watchMs = 0, watchTimer = null;
  function watch(ms) {
    watchMs = Math.max(0, Number(ms) || 0);
    clearTimeout(watchTimer);
    if (watchMs) watchTimer = setTimeout(watchTick, Math.min(watchMs, 600));
  }
  async function watchTick() {
    if (!watchMs) return;
    if (document.visibilityState === "visible" && S.key && !S.pumping) {
      try {
        if (await pull()) afterPull();
        if (S.sync === "offline") setSync("ok");
      } catch (e) {
        if (e.kind === "token" || e.kind === "rekey") { watchMs = 0; relock(e); return; }
        if (e.kind === "offline") setSync("offline");
      }
    }
    if (watchMs) watchTimer = setTimeout(watchTick, watchMs);
  }
  async function absorb(names) {
    if (names.includes("crypto.json") && S.files["crypto.json"]) S.crypto = JSON.parse(td.decode(S.files["crypto.json"].data));
    if (!S.key) return;
    if (S.crypto && S.crypto.key_id !== S.keyId) throw fail("rekey", "密码已经重设过，请输入新密码");
    for (const name of ["app", "state", "resp"]) {
      if (!names.includes(name + ".bin") || !S.files[name + ".bin"]) continue;
      const value = await unseal(name, S.files[name + ".bin"].data);
      if (name === "app") { if (S.started && S.app && S.app.v !== value.v) S.newApp = true; else S.app = value; }
      if (name === "state") { S.snap = value; S.rerenderWanted = S.started; }
      if (name === "resp") S.resp = value;
    }
  }
  let cacheTimer;
  function saveCache() {
    clearTimeout(cacheTimer);
    cacheTimer = setTimeout(() => idb.set(DB_CACHE, { ref: S.ref, files: S.files }).catch(() => {}), 400);
  }
  async function putInbox(name, bytes) {
    for (let attempt = 0; attempt < 6; attempt++) {
      const r = await gh(`/contents/${name}`, { method: "PUT", body: { message: name.slice(0, 4), branch: B_INBOX, content: b64.enc(bytes) } });
      if (r.ok) return;
      // 422: the file already exists, so an earlier attempt that looked failed did arrive (ids are random).
      if (r.status === 422) return;
      if (r.status === 404) { await checkRepo(); throw fail("missing", "Mac 还没有准备好，请确认 Mac 开着"); }
      if (r.status === 409 || r.status >= 500) { await sleep(400 * (attempt + 1) + Math.random() * 400); continue; }
      throw fail("github", `GitHub 出错（${r.status}）`);
    }
    throw fail("github", "GitHub 忙，请稍后再试");
  }

  /* ---------------------------------------------------------- requests to the Mac */
  async function relay(method, path, body, onId) {
    const id = randomId();
    onId?.(id);
    const blob = await seal("req/" + id, { id, ts: Date.now(), method, path, body: body ?? null });
    await putInbox(`req-${id}.bin`, blob);
    return new Promise((resolve, reject) => { S.waiters.set(id, { resolve, reject, until: Date.now() + WAIT_MS }); pump(); });
  }
  async function pump() {
    if (S.pumping) return;
    S.pumping = true;
    try {
      while (S.waiters.size) {
        try { await pull(); if (S.sync === "offline") setSync("syncing"); }
        catch (e) {
          if (e.kind === "token" || e.kind === "rekey") { for (const w of S.waiters.values()) w.reject(e); S.waiters.clear(); relock(e); break; }
          if (e.kind === "offline") setSync("offline");
        }
        settle();
        afterPull();
        if (S.waiters.size) await sleep(POLL_MS);
      }
    } finally { S.pumping = false; }
  }
  function settle() {
    for (const [id, w] of S.waiters) {
      if (S.resp[id]) { S.waiters.delete(id); w.resolve(S.resp[id]); }
      else if (Date.now() > w.until) { S.waiters.delete(id); w.reject(fail("timeout", "Mac 没有回应")); }
    }
    const abandoned = JSON.parse(localStorage.getItem(LS_ABANDONED) || "[]");
    const keep = abandoned.filter(a => {
      const resp = S.resp[a.id];
      if (resp && resp.status < 300) { appToast("之前没等到回应的那笔，Mac 后来已经记上了"); S.rerenderWanted = true; return false; }
      return !resp && Date.now() - a.t < 86400000;
    });
    if (keep.length !== abandoned.length) localStorage.setItem(LS_ABANDONED, JSON.stringify(keep));
  }
  function remember(id, path) {
    const list = JSON.parse(localStorage.getItem(LS_ABANDONED) || "[]");
    list.push({ id, path, t: Date.now() });
    localStorage.setItem(LS_ABANDONED, JSON.stringify(list.slice(-20)));
  }
  let rerenderTimer;
  function afterPull() {
    if (S.newApp) render();
    if (!S.rerenderWanted || S.writes > 0 || !S.started) return;
    const shell = document.querySelector(".app-shell");
    if (!shell || shell.classList.contains("hidden") || document.querySelector("dialog[open]") || typeof window.loadAdmin !== "function") {
      clearTimeout(rerenderTimer);
      rerenderTimer = setTimeout(afterPull, 1500);   // try again once the user has closed the dialog
      return;
    }
    S.rerenderWanted = false;
    window.loadAdmin(false);
  }
  const detailText = d => typeof d === "string" ? d : Array.isArray(d) ? d.map(x => x?.msg || String(x)).join("；") : "";

  async function api(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    if (method === "GET" && S.snap && Object.prototype.hasOwnProperty.call(S.snap.data, path)) return structuredClone(S.snap.data[path]);
    const write = method !== "GET" && !path.split("?")[0].endsWith("/preview");
    let id;
    setBusy(1, write ? "正在送到 Mac…" : "正在向 Mac 读取…");
    if (write) S.writes++;
    try {
      const resp = await relay(method, path, options.body, x => { id = x; });
      if (resp.status >= 200 && resp.status < 300) return resp.json ?? {};
      throw new Error(detailText(resp.json?.detail) || "操作失败，请稍后再试");
    } catch (e) {
      if (e.kind === "timeout") {
        if (write) remember(id, path);
        throw new Error(write ? "Mac 没有回应（可能关机或断网），这笔没有记上，请稍后再试" : "Mac 没有回应，请确认 Mac 开着");
      }
      if (e.kind === "offline" && write && id) {
        remember(id, path);
        throw new Error("网络中断，不确定这笔有没有送到。请过一会儿看记录确认，再决定要不要重做");
      }
      throw e;
    } finally {
      if (write) S.writes--;
      setBusy(-1);
    }
  }

  let syncing = null;
  function sync() {   // ask the Mac for fresh numbers (quotes); resolves when it answered or gave up
    if (!S.key) return Promise.resolve();
    return syncing ||= (async () => {
      S.lastSync = Date.now();
      setSync("syncing");
      const slow = setTimeout(() => { if (S.sync === "syncing") setSync("slow"); }, SYNC_SLOW_MS);
      try { await relay("POST", "/__sync", null); setSync("ok"); }
      catch (e) { setSync(e.kind === "offline" ? "offline" : "slow"); }
      finally { clearTimeout(slow); syncing = null; }
    })();
  }

  /* ---------------------------------------------------------- files from the Mac */
  async function fetchFile(path) {
    setBusy(1, "正在向 Mac 读取…");
    try {
      const resp = await relay("GET", path, null);
      if (resp.status !== 200) throw new Error(detailText(resp.json?.detail) || "读取失败，请稍后再试");
      const name = resp.filename || path.split("/").pop();
      return new File([b64.dec(resp.b64 || "")], name, { type: (resp.ctype || "application/octet-stream").split(";")[0] });
    } catch (e) {
      throw e.kind === "timeout" ? new Error("Mac 没有回应，请确认 Mac 开着") : e;
    } finally { setBusy(-1); }
  }
  function showFile(file) {
    const sheet = $("#pm-sheet"), url = URL.createObjectURL(file);
    const image = file.type.startsWith("image/");
    sheet.innerHTML = `<div class="pm-sheet-box">${image ? `<img src="${url}" alt="">` : ""}
      <h3>${esc(file.name)}</h3><p>${(file.size / 1024).toFixed(file.size < 10240 ? 1 : 0)} KB</p>
      <button class="pm-btn" data-pm-save>保存或分享</button><button class="pm-btn pm-ghost" data-pm-close>关闭</button></div>`;
    sheet.hidden = false;
    const close = () => { sheet.hidden = true; sheet.innerHTML = ""; URL.revokeObjectURL(url); };
    sheet.querySelector("[data-pm-close]").onclick = close;
    sheet.onclick = e => { if (e.target === sheet) close(); };
    sheet.querySelector("[data-pm-save]").onclick = async () => {
      if (navigator.canShare?.({ files: [file] })) {
        try { await navigator.share({ files: [file] }); return; } catch (e) { if (e.name === "AbortError") return; }
      }
      const a = document.createElement("a");
      a.href = url; a.download = file.name; document.body.appendChild(a); a.click(); a.remove();
    };
  }
  function interceptApiLinks(e) {
    const a = e.target.closest?.('a[href^="/api/"]');
    if (!a) return;
    e.preventDefault(); e.stopPropagation();
    fetchFile(a.getAttribute("href")).then(showFile).catch(err => appToast(err.message, true));
  }

  /* ---------------------------------------------------------- status pill */
  const pillEl = $("#pm-pill");
  let pillTimer;
  function snapTime() {
    if (!S.snap?.built_at) return "";
    const d = new Date(S.snap.built_at), now = new Date();
    const hm = d.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });
    return d.toDateString() === now.toDateString() ? hm : `${d.getMonth() + 1}月${d.getDate()}日 ${hm}`;
  }
  function setBusy(delta, text) { S.busy = Math.max(0, S.busy + delta); if (text) S.busyText = text; render(); }
  function setSync(value) {
    S.sync = value; render();
    if (value === "ok") { clearTimeout(pillTimer); pillTimer = setTimeout(() => { if (S.sync === "ok") { S.sync = "idle"; render(); } }, 1800); }
  }
  function render() {
    // An app that shows progress and sync state itself (window.PM_APP.showsStatus) only gets the warnings here.
    const quiet = window.PM_APP?.showsStatus === true;
    let text = "", warn = false, tap = null;
    if (S.busy && !quiet) text = S.busyText;
    else if (S.sync === "syncing") text = quiet ? "" : "正在同步…";
    else if (S.sync === "slow") { text = `Mac 没有回应 · 显示 ${snapTime()} 的数据`; warn = true; tap = sync; }
    else if (S.sync === "offline") { text = `没有网络 · 显示 ${snapTime()} 的数据`; warn = true; tap = sync; }
    else if (S.newApp) { text = "界面有更新 · 点这里重新载入"; tap = () => location.reload(); }
    else if (S.sync === "ok" && !quiet) text = `已同步 · ${snapTime()}`;
    window.dispatchEvent(new Event("pm-status"));
    pillEl.textContent = text;
    pillEl.classList.toggle("pm-show", !!text && S.started);
    pillEl.classList.toggle("pm-warn", warn);
    pillEl.classList.toggle("pm-tap", !!tap);
    pillEl.onclick = tap;
  }
  const appToast = (message, error = false) => (typeof window.toast === "function" ? window.toast(message, error) : alertPill(message));
  function alertPill(message) { pillEl.textContent = message; pillEl.classList.add("pm-show"); setTimeout(render, 3500); }

  /* ---------------------------------------------------------- setup screens */
  const BRAND = `<div class="pm-brand"><span class="pm-mark">P</span><div><b>Portfolio</b><small>PRIVATE · ENCRYPTED</small></div></div>`;
  const isIOS = /iP(hone|ad|od)/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  const standalone = navigator.standalone === true || matchMedia("(display-mode: standalone)").matches;
  function gate(inner) {
    let g = $("#pm-gate");
    if (!g) { g = document.createElement("div"); g.id = "pm-gate"; document.body.prepend(g); }
    g.innerHTML = `<div class="pm-card">${BRAND}${inner}</div>`;
    return g;
  }
  function showLoading(text = "正在载入…") { gate(`<div class="pm-spin"></div><p class="pm-center">${esc(text)}</p>`); }
  function showProblem(message, retry = true) {
    const g = gate(`<h2>暂时打不开</h2><p>${esc(message)}</p>${retry ? '<button class="pm-btn" data-retry>重试</button>' : ""}<button class="pm-btn pm-ghost" data-new-token>换一把钥匙</button>`);
    g.querySelector("[data-retry]")?.addEventListener("click", () => location.reload());
    g.querySelector("[data-new-token]").onclick = () => showTokenStep();
  }
  function showTokenStep(message = "") {
    const g = gate(`<h2>第一次在这台设备上打开</h2>
      <p>需要一把 GitHub 钥匙和你的密码。数据都在 Mac 上，GitHub 只存加密过的副本。</p>
      ${isIOS && !standalone ? '<div class="pm-note">建议先点 Safari 的分享按钮 →「添加到主屏幕」，再从主屏幕的图标打开来设置。iPhone 的主屏幕 App 和 Safari 分开保存，在这里设好的，主屏幕那边还要再设一次。</div>' : ""}
      <form data-token-form>
        <label for="pm-token">GitHub 钥匙</label>
        <input id="pm-token" type="password" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="github_pat_…" required>
        <ol>
          <li>打开 <a href="${TOKEN_URL}" target="_blank" rel="noopener">新建钥匙</a>（名称和权限已经填好）</li>
          <li><b>Repository access</b> 选 <b>Only select repositories</b> → <code>${REPO}</code></li>
          <li>拉到最下面点 <b>Generate token</b>，复制后贴到上面</li>
        </ol>
        <div class="pm-error">${esc(message)}</div>
        <button class="pm-btn" type="submit">下一步</button>
      </form>`);
    const form = g.querySelector("[data-token-form]");
    form.onsubmit = async e => {
      e.preventDefault();
      const button = form.querySelector("button"), error = form.querySelector(".pm-error");
      button.disabled = true; button.textContent = "正在检查…"; error.textContent = "";
      S.token = form.querySelector("input").value.trim();
      try {
        await checkRepo();
        S.etag = null; S.ref = null;
        await pull();
        localStorage.setItem(LS_TOKEN, S.token);
        showPasswordStep();
      } catch (err) {
        error.textContent = err.kind === "rekey" ? "" : err.message;
        if (err.kind === "rekey") { localStorage.setItem(LS_TOKEN, S.token); showPasswordStep(err.message); return; }
        button.disabled = false; button.textContent = "下一步";
      }
    };
  }
  function showPasswordStep(message = "") {
    const first = !S.crypto?.paired;
    const g = gate(first ? `<h2>设定密码</h2>
        <p>数据用这个密码加密。密码只留在你的设备上，Mac 和 GitHub 都看不到。忘了可以在 Mac 上重设，数据不会丢。</p>
        <form data-pass-form>
          <label for="pm-pass">密码（至少 6 位）</label><input id="pm-pass" type="password" autocomplete="new-password" minlength="6" required>
          <label for="pm-pass2">再输入一次</label><input id="pm-pass2" type="password" autocomplete="new-password" minlength="6" required>
          <div class="pm-error">${esc(message)}</div>
          <button class="pm-btn" type="submit">完成设置</button>
        </form>`
      : `<h2>输入密码</h2><p>这台设备第一次打开，或者刚锁定过。</p>
        <form data-pass-form>
          <label for="pm-pass">密码</label><input id="pm-pass" type="password" autocomplete="current-password" required>
          <div class="pm-error">${esc(message)}</div>
          <button class="pm-btn" type="submit">解锁</button>
        </form><button class="pm-btn pm-ghost" data-new-token>换一把钥匙</button>`);
    g.querySelector("[data-new-token]")?.addEventListener("click", () => showTokenStep());
    const form = g.querySelector("[data-pass-form]");
    form.onsubmit = async e => {
      e.preventDefault();
      const button = form.querySelector("button"), error = form.querySelector(".pm-error"), label = button.textContent;
      const pass = form.querySelector("#pm-pass").value;
      if (first && pass !== form.querySelector("#pm-pass2").value) { error.textContent = "两次输入的密码不一样"; return; }
      if (first && pass.length < 6) { error.textContent = "密码至少 6 位"; return; }
      button.disabled = true; error.textContent = ""; button.textContent = first ? "正在设定…" : "正在解锁…";
      try {
        if (first) await pair(pass, t => { button.textContent = t; }); else await unlock(pass);
        await enter();
      } catch (err) {
        if (err.kind === "taken") { showPasswordStep(err.message); return; }
        error.textContent = err.message; button.disabled = false; button.textContent = label;
      }
    };
    setTimeout(() => g.querySelector("#pm-pass")?.focus(), 50);
  }
  async function storeKey(raw, kid) {
    S.key = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    S.keyId = kid;
    raw.fill(0);
    await idb.set(DB_KEY, { key: S.key, kid }).catch(() => {});
  }
  async function unlock(pass) {
    const raw = await deriveRaw(pass, S.crypto.salt, S.crypto.iter);
    const kid = await keyIdOf(raw);
    if (kid !== S.crypto.key_id) throw fail("password", "密码不对");
    await storeKey(raw, kid);
  }
  async function pair(pass, progress) {
    const raw = await deriveRaw(pass, S.crypto.salt, S.crypto.iter);
    const kid = await keyIdOf(raw);
    const pub = await crypto.subtle.importKey("spki", b64.dec(S.crypto.pub), { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
    const message = te.encode(JSON.stringify({ key: b64.enc(raw), ts: Date.now() }));
    await putInbox(`pair-${randomId()}.bin`, new Uint8Array(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pub, message)));
    progress("正在等 Mac 确认…");
    const until = Date.now() + 60000;
    while (Date.now() < until && !S.crypto?.paired) {
      await sleep(1500);
      try { await pull(); } catch (e) { if (e.kind !== "offline") throw e; }
    }
    if (!S.crypto?.paired) throw fail("mac", "Mac 没有回应。设定密码时 Mac 要开着，请稍后再试");
    if (S.crypto.key_id !== kid) throw fail("taken", "密码已经在别的设备上设定过了，请输入那个密码");
    await storeKey(raw, kid);
  }
  async function enter() {
    await absorb(Object.keys(S.files));
    if (!S.app || !S.snap) {
      showLoading("正在等 Mac 准备数据…");
      const until = Date.now() + 60000;
      while ((!S.app || !S.snap) && Date.now() < until) { await sleep(1500); try { await pull(); } catch (e) { if (e.kind !== "offline") throw e; } }
      if (!S.app || !S.snap) return showProblem("Mac 还没有准备好数据，请确认 Mac 开着");
    }
    launch();
    sync();
  }
  async function relock(err) {
    await idb.del(DB_KEY).catch(() => {});
    if (err.kind === "token") localStorage.removeItem(LS_TOKEN);
    location.reload();
  }
  async function lock(confirmed = false) {
    if (!confirmed && !confirm("锁定后，这台设备下次打开要重新输入密码。")) return;
    await idb.del(DB_KEY).catch(() => {});
    location.reload();
  }

  /* ---------------------------------------------------------- run the app */
  const PM = {
    api, lock, sync,
    address: () => location.origin + location.pathname,
    download: path => fetchFile(path).then(showFile),
    file: fetchFile,
    status: () => ({ sync: S.sync, busy: S.busy, at: S.snap?.built_at || null }),
    read, watch,
  };
  function launch() {
    if (S.started) return;
    S.started = true;
    window.PM_PHONE = PM;
    const style = document.createElement("style");
    style.textContent = S.app.css;
    document.head.appendChild(style);
    $("#pm-gate")?.remove();
    document.body.insertAdjacentHTML("afterbegin", S.app.html);
    document.addEventListener("click", interceptApiLinks, true);
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible" && Date.now() - S.lastSync > RESYNC_AFTER_MS) sync();
    });
    const script = document.createElement("script");
    script.src = URL.createObjectURL(new Blob([S.app.js], { type: "text/javascript" }));
    document.body.appendChild(script);
    render();
  }

  async function start() {
    if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
    S.token = localStorage.getItem(LS_TOKEN);
    if (!S.token) return showTokenStep();
    const saved = await idb.get(DB_KEY).catch(() => null);
    if (saved?.key) { S.key = saved.key; S.keyId = saved.kid; }
    // Open at once from the copy saved on this device, then catch up.
    const cache = S.key ? await idb.get(DB_CACHE).catch(() => null) : null;
    if (cache?.files) {
      try { S.files = cache.files; S.ref = cache.ref; await absorb(Object.keys(S.files)); if (S.app && S.snap) launch(); }
      catch { S.files = {}; S.ref = null; S.app = S.snap = null; S.resp = {}; }
    }
    if (!S.started) showLoading();
    try { await pull(); }
    catch (e) {
      if (e.kind === "token") { localStorage.removeItem(LS_TOKEN); return showTokenStep(e.message); }
      if (e.kind === "rekey") { await idb.del(DB_KEY).catch(() => {}); S.key = null; if (S.started) return location.reload(); return showPasswordStep(e.message); }
      if (S.started) { setSync(e.kind === "offline" ? "offline" : "slow"); return; }
      return showProblem(e.message);
    }
    if (!S.key || !S.crypto?.paired || S.crypto.key_id !== S.keyId) {
      await idb.del(DB_KEY).catch(() => {}); S.key = null;
      return showPasswordStep();
    }
    if (!S.started) return enter();
    afterPull();
    sync();
  }
  start().catch(e => showProblem(e.message || "载入失败"));
})();
