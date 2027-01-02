(function () {
  const form = document.getElementById('auth-form');
  if (!form) return;
  const btn = document.getElementById('submit-btn');
  const statusEl = document.getElementById('pow-status');
  const hidden = document.getElementById('altcha-input');

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }

  function bytesToHex(buf) {
    return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
  }

  async function solveAltcha(challenge) {
    const p = challenge.parameters;
    const nonce = hexToBytes(p.nonce);
    const salt = hexToBytes(p.salt);
    const prefix = p.keyPrefix.toLowerCase();
    const pwdBuf = new Uint8Array(nonce.length + 4);
    pwdBuf.set(nonce, 0);
    const view = new DataView(pwdBuf.buffer);
    const t0 = performance.now();

    for (let counter = 0; counter < 1000000; counter++) {
      view.setUint32(nonce.length, counter, false);
      const key = await crypto.subtle.importKey('raw', pwdBuf, 'PBKDF2', false, ['deriveBits']);
      const bits = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt, iterations: p.cost, hash: 'SHA-256' },
        key,
        p.keyLength * 8
      );
      const hex = bytesToHex(bits);
      if (hex.startsWith(prefix)) {
        return { counter, derivedKey: hex, time: Math.round(performance.now() - t0) };
      }
    }
    throw new Error('Could not solve verification challenge');
  }

  form.addEventListener('submit', async function (e) {
    if (hidden.value) return;
    e.preventDefault();
    btn.disabled = true;
    statusEl.textContent = 'Verifying browser…';
    try {
      const res = await fetch('/challenge', { cache: 'no-store' });
      if (!res.ok) throw new Error('Challenge fetch failed (' + res.status + ')');
      const challenge = await res.json();
      const solution = await solveAltcha(challenge);
      const payload = JSON.stringify({ challenge, solution });
      hidden.value = btoa(payload);
      form.submit();
    } catch (err) {
      btn.disabled = false;
      statusEl.textContent = 'Verification failed: ' + err.message;
    }
  });
})();
