/* Unlock gate for the online dashboard (alexdemir.com/office/).
   The office data is published encrypted (data.json, AES-256-GCM, key from a passphrase via PBKDF2).
   This script asks for the passphrase, decrypts the data in the browser, then runs the page's
   own scripts (marked type="text/office" by scripts/publish_office.py).
   Embedded views (?embed=1) wait for the parent page to unlock instead of asking again.
   Visit ?lock to forget the saved key on this device. Not used by the local dashboard. */
(function () {
  var KEY = 'vo-key';
  var b64 = function (s) { return Uint8Array.from(atob(s), function (c) { return c.charCodeAt(0); }); };
  var to64 = function (buf) { return btoa(String.fromCharCode.apply(null, new Uint8Array(buf))); };

  function run(js) {
    var s = document.createElement('script'); s.text = js; document.head.appendChild(s);
    document.querySelectorAll('script[type="text/office"]').forEach(function (old) {
      var n = document.createElement('script'); n.text = old.text; old.replaceWith(n);
    });
  }

  // Embedded view: take the data from the parent page once it has unlocked.
  if (/embed/.test(location.search) && parent !== window) {
    var wait = setInterval(function () {
      var p; try { p = parent.__office; } catch (e) { clearInterval(wait); return; }
      if (p) { clearInterval(wait); p.then(run, function () {}); }
    }, 50);
    return;
  }

  if (/[?&]lock\b/.test(location.search)) { localStorage.removeItem(KEY); sessionStorage.removeItem(KEY); }

  window.__office = fetch('data.json', { cache: 'no-store' }).then(function (r) { return r.json(); }).then(function (env) {
    var iv = b64(env.iv), ct = b64(env.ct);
    function open(key) {
      return crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, ct)
        .then(function (pt) { return new TextDecoder().decode(pt); });
    }
    function saved() {
      var s = JSON.parse(localStorage.getItem(KEY) || sessionStorage.getItem(KEY) || 'null');
      if (!s || s.salt !== env.salt) return Promise.reject();
      return crypto.subtle.importKey('raw', b64(s.k), 'AES-GCM', false, ['decrypt']).then(open);
    }
    function ask() {
      return new Promise(function (resolve) {
        var d = document.createElement('div');
        d.innerHTML =
          '<form style="position:fixed;inset:0;z-index:99999;display:grid;place-items:center;background:#f4f0ea;font:15px system-ui,-apple-system,sans-serif;color:#1d2230">' +
          '<div style="width:min(340px,88vw);background:#fff;border-radius:18px;padding:26px;box-shadow:0 18px 50px rgba(20,28,40,.14)">' +
          '<div style="font-weight:600;font-size:19px;margin-bottom:4px">Virtual Office</div>' +
          '<div style="color:#6b7080;font-size:13px;margin-bottom:16px">Enter the office passphrase.</div>' +
          '<input name="u" autocomplete="username" value="Virtual Office" style="display:none">' +
          '<input name="p" type="password" autocomplete="current-password" required autofocus placeholder="Passphrase" style="width:100%;box-sizing:border-box;padding:12px 14px;border:1px solid #d9dbe2;border-radius:10px;font:inherit">' +
          '<label style="display:flex;gap:8px;align-items:center;margin:12px 0 16px;font-size:13px;color:#454a58"><input name="r" type="checkbox" checked>Remember this device</label>' +
          '<button style="width:100%;padding:12px;border:0;border-radius:10px;background:#1d2230;color:#fff;font:inherit;font-weight:600">Unlock</button>' +
          '<div id="vo-err" style="color:#c0392b;font-size:13px;margin-top:10px;min-height:1em"></div></div></form>';
        var f = d.firstChild; document.body.appendChild(f);
        f.onsubmit = function (e) {
          e.preventDefault();
          var err = f.querySelector('#vo-err'); err.textContent = 'Unlocking…';
          crypto.subtle.importKey('raw', new TextEncoder().encode(f.p.value), 'PBKDF2', false, ['deriveKey'])
            .then(function (base) {
              return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: b64(env.salt), iterations: env.iter, hash: 'SHA-256' },
                base, { name: 'AES-GCM', length: 256 }, true, ['decrypt']);
            })
            .then(function (key) {
              return open(key).then(function (js) {
                return crypto.subtle.exportKey('raw', key).then(function (raw) {
                  (f.r.checked ? localStorage : sessionStorage).setItem(KEY, JSON.stringify({ salt: env.salt, k: to64(raw) }));
                  f.remove(); resolve(js);
                });
              });
            })
            .catch(function () { err.textContent = 'Wrong passphrase.'; f.p.select(); });
        };
      });
    }
    return saved().catch(ask);
  });
  window.__office.then(run, function () {
    var d = document.createElement('div');
    d.style.cssText = 'position:fixed;inset:0;z-index:99999;display:grid;place-items:center;background:#f4f0ea;font:15px system-ui,-apple-system,sans-serif;color:#1d2230;text-align:center;padding:24px';
    d.innerHTML = '<div><div style="font-weight:600;font-size:18px;margin-bottom:6px">Can\u2019t reach the office</div>' +
      '<div style="color:#6b7080;font-size:14px;margin-bottom:16px">Check your connection and try again.</div>' +
      '<button onclick="location.reload()" style="padding:11px 18px;border:0;border-radius:10px;background:#1d2230;color:#fff;font:inherit;font-weight:600">Try again</button></div>';
    document.body.appendChild(d);
  });
})();
