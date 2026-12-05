/* Shared password lock for the surprise page and the album.
   Files are AES-GCM encrypted (12-byte IV + ciphertext); the key comes from the password with PBKDF2-SHA256. */
(() => {
  const base = document.currentScript.src.replace(/lock\.js(\?.*)?$/, '');
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const toB64 = u => btoa(String.fromCharCode(...u));
  const KEY = 'jm-k';
  let key = null;

  const store = {
    get() { try { return localStorage.getItem(KEY) || sessionStorage.getItem(KEY); } catch (e) { return null; } },
    set(v, keep) { try { (keep ? localStorage : sessionStorage).setItem(KEY, v); } catch (e) {} },
    clear() { try { localStorage.removeItem(KEY); sessionStorage.removeItem(KEY); } catch (e) {} }
  };

  async function derive(pw, cfg) {
    const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({name: 'PBKDF2', salt: b64(cfg.salt), iterations: cfg.iter, hash: 'SHA-256'}, k, 256);
    return new Uint8Array(bits);
  }
  async function dec(buf) {
    const u = new Uint8Array(buf);
    return crypto.subtle.decrypt({name: 'AES-GCM', iv: u.slice(0, 12)}, key, u.slice(12));
  }
  async function tryRaw(raw, cfg) {
    try {
      key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
      const t = new TextDecoder().decode(await dec(b64(cfg.check).buffer));
      if (t !== 'unlocked-ok') throw 0;
      return true;
    } catch (e) { key = null; return false; }
  }

  function ui(cfg) {
    return new Promise(done => {
      const css = `
#lk{position:fixed;inset:0;z-index:999;display:grid;place-items:center;padding:20px;background:#fdeef2;font:16px/1.5 Nunito,system-ui,sans-serif;color:#3d0d21}
#lk .c{width:min(100%,400px);background:#fff;border-radius:18px;padding:30px 26px;box-shadow:0 20px 50px -20px rgba(60,10,30,.45);text-align:center}
#lk .lockico{width:64px;height:64px;margin:0 auto 10px;border-radius:50%;background:#8c1d45;display:grid;place-items:center}
#lk h1{font:400 34px/1.1 Shrikhand,Georgia,serif;color:#8c1d45;margin:0 0 6px}
#lk p{margin:0 0 18px;opacity:.8}
#lk input[type=password]{width:100%;min-height:50px;font-size:17px;padding:0 14px;border-radius:12px;border:2px solid #e4b7c6;outline:none}
#lk input[type=password]:focus{border-color:#8c1d45}
#lk label{display:flex;align-items:center;justify-content:center;gap:8px;margin:12px 0;min-height:44px;cursor:pointer;font-size:15px}
#lk label input{width:20px;height:20px;accent-color:#8c1d45}
#lk button{width:100%;min-height:50px;border:0;border-radius:999px;background:#8c1d45;color:#fff;font:800 17px Nunito,sans-serif;cursor:pointer}
#lk button:disabled{opacity:.6}
#lk .err{color:#c2185b;font-weight:700;min-height:1.5em;margin:10px 0 0}
#lk .shake{animation:lkshake .35s}
@keyframes lkshake{25%{transform:translateX(-8px)}75%{transform:translateX(8px)}}
@media(prefers-reduced-motion:reduce){#lk .shake{animation:none}}
@media(prefers-color-scheme:dark){#lk{background:#22101a;color:#fbe6ee}#lk .c{background:#2f1623;color:#fbe6ee}#lk h1{color:#ff8fb1}#lk input[type=password]{background:#22101a;color:#fbe6ee;border-color:#7a4a5c}}`;
      const st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);
      const el = document.createElement('div'); el.id = 'lk';
      el.innerHTML = `<form class="c" autocomplete="on">
        <div class="lockico"><svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round"><rect x="4" y="10" width="16" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg></div>
        <h1>Just for us two</h1>
        <p>Type our password to open.</p>
        <input type="text" name="username" value="us" autocomplete="username" hidden>
        <input type="password" id="lk-pw" autocomplete="current-password" aria-label="Password" required>
        <label><input type="checkbox" id="lk-keep" checked> Remember on this device</label>
        <button type="submit" id="lk-go">Unlock</button>
        <div class="err" id="lk-err" role="alert"></div>
      </form>`;
      document.body.appendChild(el);
      const f = el.querySelector('form'), pw = el.querySelector('#lk-pw'), go = el.querySelector('#lk-go'), err = el.querySelector('#lk-err');
      pw.focus();
      f.addEventListener('submit', async e => {
        e.preventDefault();
        go.disabled = true; go.textContent = 'Checking…'; err.textContent = '';
        const raw = await derive(pw.value, cfg);
        if (await tryRaw(raw, cfg)) {
          store.set(toB64(raw), el.querySelector('#lk-keep').checked);
          el.remove(); st.remove(); done();
        } else {
          go.disabled = false; go.textContent = 'Unlock'; err.textContent = "That's not it. Try again.";
          f.classList.remove('shake'); void f.offsetWidth; f.classList.add('shake'); pw.select();
        }
      });
    });
  }

  async function open() {
    if (!window.crypto || !crypto.subtle) { document.body.innerHTML = '<p style="padding:24px;font:18px sans-serif">Please open this link in Chrome, Safari or Firefox over https.</p>'; throw new Error('no crypto'); }
    const cfg = await (await fetch(base + 'lock.json', {cache: 'no-store'})).json();
    const saved = store.get();
    if (saved && await tryRaw(b64(saved), cfg)) return;
    store.clear();
    await ui(cfg);
  }
  async function fetchBuf(path) {
    const r = await fetch(path);
    if (!r.ok) throw new Error(r.status + ' ' + path);
    return dec(await r.arrayBuffer());
  }
  window.Lock = {
    open,
    fetchURL: async (path, type) => URL.createObjectURL(new Blob([await fetchBuf(path)], {type})),
    fetchText: async path => new TextDecoder().decode(await fetchBuf(path)),
    forget() { store.clear(); location.reload(); }
  };
})();
