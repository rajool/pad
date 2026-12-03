/* The page side of the chrome-devtools sign-in pad (reference/pad.md).
 *
 * The person opens a link the computer made for one sign-in tab, types (or autofills) the
 * password here, and gets back a sealed text to paste into the chat. Everything the page
 * needs is in the link's #fragment, which the browser never sends to the server: the
 * request id, the computer's two one-time public keys (ECDH P-384 and ML-KEM-768), the
 * site's host, the fields and the expiry. The values are encrypted to both keys at once: an
 * ML-KEM-768 encapsulation and an ECDH P-384 exchange, their two secrets joined in
 * HKDF-SHA-384, then AES-256-GCM with the id, host, fields and expiry bound in as additional
 * data. Only the computer that made the link can open them, once, and opening needs both
 * private keys, so a break of either kind of key alone opens nothing. The page itself sends
 * nothing anywhere: its Content-Security-Policy allows no connection, and the sealed text
 * leaves only by the clipboard.
 *
 * Plain ES2017 with no dependencies. WebCrypto has neither ML-KEM nor SHA-3, so this file
 * carries its own Keccak (FIPS 202) and ML-KEM-768 encapsulation (FIPS 203), in ordinary
 * 32-bit arithmetic (no BigInt, no WebAssembly). The interface text comes from the page's
 * <script type="application/json" id="pad-strings"> block, so a published copy can carry
 * its own language with this file unchanged; STRINGS below is the English default.
 * When loaded outside a browser (the tests), it only defines globalThis.yarPad.
 */
(function (root) {
  'use strict';

  var PREFIX = 'yarpad2';
  var KINDS = ['user', 'password', 'code'];
  var ID = /^[A-Za-z0-9_-]{16}$/;
  var KEY = /^[A-Za-z0-9_-]{130}$/;      // P-384 public key, uncompressed: 97 bytes
  var KEM = /^[A-Za-z0-9_-]{1579}$/;     // ML-KEM-768 encapsulation key: 1184 bytes
  var HOST = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$/;
  var MAX_VALUE = 512;

  var STRINGS = {
    title: 'Sign-in pad',
    intro: 'What you type here is locked on this device. Only the computer that made this link can open it, and only once. This page sends nothing anywhere.',
    site: 'Site',
    tab: 'Tab',
    profile: 'Window',
    expires: 'This link works until {time}.',
    user: 'Username or card number',
    password: 'Password',
    code: 'Verification code',
    show: 'Show the password',
    seal: 'Lock and copy',
    sealing: 'Locking…',
    copied: 'Copied. Go back to the chat, paste it there and send it.',
    copy_failed: 'It is locked, but the automatic copy did not work. Tap Copy, or select the text below and copy it.',
    copy: 'Copy',
    copied_again: 'Copied.',
    cleared: 'The fields were cleared. The locked text is of no use to anyone but that computer.',
    empty: 'Fill in every field.',
    expired: 'This link has expired. Ask for a new one.',
    bad_link: 'This link is incomplete or damaged. Ask for a new one.',
    no_crypto: 'This browser cannot lock the text here. Open the link in Safari or Chrome.',
    failed: 'Locking failed. Ask for a new link.'
  };

  function utf8(text) {
    return new TextEncoder().encode(text);
  }

  function concat(parts) {
    var length = 0, i;
    for (i = 0; i < parts.length; i++) length += parts[i].length;
    var out = new Uint8Array(length), at = 0;
    for (i = 0; i < parts.length; i++) {
      out.set(parts[i], at);
      at += parts[i].length;
    }
    return out;
  }

  function b64uEncode(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return root.btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64uDecode(text) {
    var s = String(text).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = root.atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  /* ---- Keccak-f[1600] and its sponge (FIPS 202) ----
   * Each 64-bit lane is two 32-bit words, low word first, so byte n of the state is byte
   * n % 4 of word n >> 2. */

  var ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
  var RC = (function () {
    /* the round constants, from the LFSR rc of FIPS 202, as low and high words */
    var out = new Uint32Array(48), r = 1;
    for (var round = 0; round < 24; round++) {
      for (var j = 0; j < 7; j++) {
        var bit = (1 << j) - 1;
        if (r & 1) out[2 * round + (bit >> 5)] ^= 1 << (bit & 31);
        r = ((r << 1) ^ (r & 0x80 ? 0x71 : 0)) & 0xff;
      }
    }
    return out;
  })();

  function keccakF(s) {
    var c = new Uint32Array(10), b = new Uint32Array(50);
    var x, y, i, lo, hi, n, t;
    for (var round = 0; round < 24; round++) {
      for (x = 0; x < 10; x++) c[x] = s[x] ^ s[x + 10] ^ s[x + 20] ^ s[x + 30] ^ s[x + 40];
      for (x = 0; x < 5; x++) {
        var p = 2 * ((x + 4) % 5), q = 2 * ((x + 1) % 5);
        lo = c[p] ^ ((c[q] << 1) | (c[q + 1] >>> 31));
        hi = c[p + 1] ^ ((c[q + 1] << 1) | (c[q] >>> 31));
        for (y = 0; y < 50; y += 10) {
          s[2 * x + y] ^= lo;
          s[2 * x + y + 1] ^= hi;
        }
      }
      for (x = 0; x < 5; x++) {
        for (y = 0; y < 5; y++) {
          i = x + 5 * y;
          lo = s[2 * i];
          hi = s[2 * i + 1];
          n = ROT[i];
          if (n >= 32) {
            t = lo; lo = hi; hi = t;
            n -= 32;
          }
          if (n) {
            t = (lo << n) | (hi >>> (32 - n));
            hi = (hi << n) | (lo >>> (32 - n));
            lo = t;
          }
          t = 2 * (y + 5 * ((2 * x + 3 * y) % 5));
          b[t] = lo;
          b[t + 1] = hi;
        }
      }
      for (y = 0; y < 25; y += 5) {
        for (x = 0; x < 5; x++) {
          i = 2 * (x + y);
          var j1 = 2 * ((x + 1) % 5 + y), j2 = 2 * ((x + 2) % 5 + y);
          s[i] = b[i] ^ (~b[j1] & b[j2]);
          s[i + 1] = b[i + 1] ^ (~b[j1 + 1] & b[j2 + 1]);
        }
      }
      s[0] ^= RC[2 * round];
      s[1] ^= RC[2 * round + 1];
    }
  }

  /* Absorbs `input`; the function it returns gives the output one block (`rate` bytes) at a time,
   * and its `wipe` clears the state, which still holds the last output. */
  function sponge(rate, suffix, input) {
    var s = new Uint32Array(50), at = 0, fresh = true;
    for (var i = 0; i < input.length; i++) {
      s[at >> 2] ^= input[i] << (8 * (at & 3));
      if (++at === rate) {
        keccakF(s);
        at = 0;
      }
    }
    s[at >> 2] ^= suffix << (8 * (at & 3));
    s[(rate - 1) >> 2] ^= 0x80 << (8 * ((rate - 1) & 3));
    keccakF(s);
    var next = function () {
      if (!fresh) keccakF(s);
      fresh = false;
      var out = new Uint8Array(rate);
      for (var j = 0; j < rate; j++) out[j] = s[j >> 2] >>> (8 * (j & 3));
      return out;
    };
    next.wipe = function () { s.fill(0); };
    return next;
  }

  function keccak(rate, suffix, input, length) {
    var next = sponge(rate, suffix, input), out = new Uint8Array(length), at = 0;
    while (at < length) {
      var block = next();
      out.set(block.subarray(0, Math.min(rate, length - at)), at);
      block.fill(0);
      at += rate;
    }
    next.wipe();
    return out;
  }

  function sha3_256(input) { return keccak(136, 0x06, input, 32); }
  function sha3_512(input) { return keccak(72, 0x06, input, 64); }
  function shake128(input, length) { return keccak(168, 0x1f, input, length); }
  function shake256(input, length) { return keccak(136, 0x1f, input, length); }

  /* ---- ML-KEM-768 encapsulation (FIPS 203) ----
   * A polynomial is an Int32Array of 256 coefficients in [0, q); every product stays far
   * below 2^53, so plain numbers hold it exactly. */

  var Q = 3329;
  var EK_BYTES = 1184;                   // 384 k + 32, with k = 3
  var CT_BYTES = 1088;                   // 32 (du k + dv), with du = 10, dv = 4

  function bitrev7(i) {
    var r = 0;
    for (var b = 0; b < 7; b++) r |= ((i >> b) & 1) << (6 - b);
    return r;
  }

  function pow17(e) {
    var x = 1;
    for (var n = 0; n < e; n++) x = (x * 17) % Q;
    return x;
  }

  var ZETAS = [], GAMMAS = [];
  for (var zi = 0; zi < 128; zi++) {
    ZETAS.push(pow17(bitrev7(zi)));
    GAMMAS.push(pow17(2 * bitrev7(zi) + 1));
  }

  function ntt(f) {
    var k = 1;
    for (var len = 128; len >= 2; len >>= 1) {
      for (var start = 0; start < 256; start += 2 * len) {
        var z = ZETAS[k++];
        for (var j = start; j < start + len; j++) {
          var t = (z * f[j + len]) % Q;
          f[j + len] = (f[j] - t + Q) % Q;
          f[j] = (f[j] + t) % Q;
        }
      }
    }
    return f;
  }

  function invNtt(f) {
    var k = 127;
    for (var len = 2; len <= 128; len <<= 1) {
      for (var start = 0; start < 256; start += 2 * len) {
        var z = ZETAS[k--];
        for (var j = start; j < start + len; j++) {
          var t = f[j];
          f[j] = (t + f[j + len]) % Q;
          f[j + len] = (z * (f[j + len] - t + Q)) % Q;
        }
      }
    }
    for (var i = 0; i < 256; i++) f[i] = (f[i] * 3303) % Q;
    return f;
  }

  /* acc += f * g in the NTT domain (MultiplyNTTs, then the sum) */
  function mulAdd(f, g, acc) {
    for (var i = 0; i < 128; i++) {
      var a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1];
      acc[2 * i] = (acc[2 * i] + a0 * b0 + ((a1 * b1) % Q) * GAMMAS[i]) % Q;
      acc[2 * i + 1] = (acc[2 * i + 1] + a0 * b1 + a1 * b0) % Q;
    }
  }

  function sampleNtt(seed) {
    var next = sponge(168, 0x1f, seed), a = new Int32Array(256), j = 0;
    while (j < 256) {
      var c = next();
      for (var p = 0; p < 168 && j < 256; p += 3) {
        var d1 = c[p] | ((c[p + 1] & 15) << 8), d2 = (c[p + 1] >> 4) | (c[p + 2] << 4);
        if (d1 < Q) a[j++] = d1;
        if (d2 < Q && j < 256) a[j++] = d2;
      }
    }
    return a;
  }

  /* SamplePolyCBD with eta = 2, from 128 bytes */
  function cbd2(bytes) {
    var f = new Int32Array(256);
    for (var i = 0; i < 256; i++) {
      var v = bytes[i >> 1] >> (4 * (i & 1));
      f[i] = ((v & 1) + ((v >> 1) & 1) - ((v >> 2) & 1) - ((v >> 3) & 1) + Q) % Q;
    }
    return f;
  }

  function decode12(bytes, at) {
    var f = new Int32Array(256);
    for (var i = 0; i < 128; i++) {
      var b0 = bytes[at + 3 * i], b1 = bytes[at + 3 * i + 1], b2 = bytes[at + 3 * i + 2];
      f[2 * i] = b0 | ((b1 & 15) << 8);
      f[2 * i + 1] = (b1 >> 4) | (b2 << 4);
    }
    return f;
  }

  function encodeBits(f, d, out, at) {
    var acc = 0, bits = 0;
    for (var i = 0; i < 256; i++) {
      acc |= f[i] << bits;
      bits += d;
      while (bits >= 8) {
        out[at++] = acc & 0xff;
        acc >>>= 8;
        bits -= 8;
      }
    }
    return at;
  }

  function compress(x, d) {
    return Math.floor((x * (1 << (d + 1)) + Q) / (2 * Q)) & ((1 << d) - 1);
  }

  /* The input checks of FIPS 203, 7.2: the length, and every coefficient of t below q. */
  function kemKeyOk(ek) {
    if (!(ek instanceof Uint8Array) || ek.length !== EK_BYTES) return false;
    for (var i = 0; i < 1152; i += 3) {
      if ((ek[i] | ((ek[i + 1] & 15) << 8)) >= Q || ((ek[i + 1] >> 4) | (ek[i + 2] << 4)) >= Q) return false;
    }
    return true;
  }

  /* ML-KEM.Encaps_internal with the 32 random bytes m: {key: K, ciphertext: c}. */
  function encapsWith(ek, m) {
    if (!kemKeyOk(ek)) throw new Error('key');
    var gInput = concat([m, sha3_256(ek)]);
    var g = sha3_512(gInput);
    gInput.fill(0);
    var r = g.slice(32), i, j, k;
    var seed = new Uint8Array(34), t = [], A = [], y = [], n = 0;
    seed.set(ek.subarray(1152));
    for (i = 0; i < 3; i++) {
      t.push(decode12(ek, 384 * i));
      A.push([]);
      for (j = 0; j < 3; j++) {
        seed[32] = j;
        seed[33] = i;
        A[i].push(sampleNtt(seed));
      }
    }
    var prf = function () {
      var input = new Uint8Array(33);
      input.set(r);
      input[32] = n++;
      var bytes = shake256(input, 128);
      input.fill(0);
      var f = cbd2(bytes);
      bytes.fill(0);
      return f;
    };
    for (i = 0; i < 3; i++) y.push(ntt(prf()));
    var e1 = [prf(), prf(), prf()], e2 = prf();
    var c = new Uint8Array(CT_BYTES), at = 0;
    for (i = 0; i < 3; i++) {
      var u = new Int32Array(256);
      for (j = 0; j < 3; j++) mulAdd(A[j][i], y[j], u);
      invNtt(u);
      for (k = 0; k < 256; k++) u[k] = compress((u[k] + e1[i][k]) % Q, 10);
      at = encodeBits(u, 10, c, at);
    }
    var v = new Int32Array(256);
    for (j = 0; j < 3; j++) mulAdd(t[j], y[j], v);
    invNtt(v);
    for (k = 0; k < 256; k++) {
      var mu = (m[k >> 3] >> (k & 7)) & 1 ? 1665 : 0;
      v[k] = compress((v[k] + e2[k] + mu) % Q, 4);
    }
    encodeBits(v, 4, c, at);
    var key = g.slice(0, 32);
    [g, r, e2, v].concat(y, e1).forEach(function (a) { a.fill(0); });
    return { key: key, ciphertext: c };
  }

  /* ML-KEM.Encaps: a fresh m from the browser's random source. */
  function encaps(ek) {
    var m = root.crypto.getRandomValues(new Uint8Array(32));
    try {
      return encapsWith(ek, m);
    } finally {
      m.fill(0);
    }
  }

  function decodeOk(text, length) {
    try {
      return b64uDecode(text).length === length;
    } catch (e) {
      return false;
    }
  }

  /* The request in a link's #fragment: {req} or {error: 'link'}; `expired` beside it. */
  function parse(fragment, nowMs) {
    var q = new URLSearchParams(String(fragment || '').replace(/^#/, ''));
    if (q.get('v') !== '2') return { error: 'link' };
    var id = q.get('i') || '';
    var key = q.get('k') || '';
    var kem = q.get('m') || '';
    var host = (q.get('h') || '').toLowerCase();
    var fields = (q.get('f') || '').split(',');
    var expires = Number(q.get('e'));
    if (!ID.test(id) || !KEY.test(key) || !KEM.test(kem) || !HOST.test(host)) return { error: 'link' };
    if (!decodeOk(key, 97) || !kemKeyOk(b64uDecode(kem))) return { error: 'link' };
    if (fields.length < 1 || fields.length > 3) return { error: 'link' };
    for (var i = 0; i < fields.length; i++) {
      if (KINDS.indexOf(fields[i]) < 0 || fields.indexOf(fields[i]) !== i) return { error: 'link' };
    }
    if (!isFinite(expires) || expires <= 0 || Math.floor(expires) !== expires) return { error: 'link' };
    var labels = (q.get('n') || '').split('|');
    var req = {
      id: id,
      key: key,
      kem: kem,
      host: host,
      fields: fields,
      labels: fields.map(function (_, j) { return (labels[j] || '').slice(0, 60); }),
      expires: expires,
      site: (q.get('s') || '').slice(0, 80),
      profile: (q.get('p') || '').slice(0, 40)
    };
    return { req: req, expired: (nowMs === undefined ? Date.now() : nowMs) / 1000 >= expires };
  }

  /* What the ciphertext is bound to: a token sealed for an altered link never opens. */
  function aad(req) {
    return utf8([PREFIX, req.id, req.host, req.fields.join(','), String(req.expires)].join('\n'));
  }

  /* Seal the values (one string per field, in the link's order) to the link's two keys:
   * K from ML-KEM-768 and Z from ECDH P-384 go together into HKDF-SHA-384, whose info binds
   * both public keys of the exchange and digests of the encapsulation key and ciphertext. */
  function seal(req, values) {
    var subtle = root.crypto && root.crypto.subtle;
    if (!subtle) return Promise.reject(new Error('no_crypto'));
    if (!Array.isArray(values) || values.length !== req.fields.length) return Promise.reject(new Error('empty'));
    for (var i = 0; i < values.length; i++) {
      if (typeof values[i] !== 'string' || !values[i].length || values[i].length > MAX_VALUE) {
        return Promise.reject(new Error('empty'));
      }
    }
    var serverRaw = b64uDecode(req.key);
    var kemRaw = b64uDecode(req.kem);
    var curve = { name: 'ECDH', namedCurve: 'P-384' };
    var state = {};
    try {
      state.kem = encaps(kemRaw);
    } catch (e) {
      return Promise.reject(new Error('failed'));
    }
    return subtle.importKey('raw', serverRaw, curve, false, []).then(function (server) {
      state.server = server;
      return subtle.generateKey(curve, true, ['deriveBits']);
    }).then(function (pair) {
      state.pair = pair;
      return subtle.exportKey('raw', pair.publicKey);
    }).then(function (epk) {
      state.epk = new Uint8Array(epk);
      return subtle.deriveBits({ name: 'ECDH', public: state.server }, state.pair.privateKey, 384);
    }).then(function (shared) {
      state.z = new Uint8Array(shared);
      return Promise.all([subtle.digest('SHA-384', kemRaw), subtle.digest('SHA-384', state.kem.ciphertext)]);
    }).then(function (digests) {
      state.info = concat([utf8(PREFIX + ' aes-256-gcm'), serverRaw, state.epk,
        new Uint8Array(digests[0]), new Uint8Array(digests[1])]);
      var ikm = concat([state.kem.key, state.z]);
      state.kem.key.fill(0);
      state.z.fill(0);
      return subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']).then(function (k) {
        ikm.fill(0);
        return k;
      });
    }).then(function (ikm) {
      return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-384', salt: utf8(req.id), info: state.info },
        ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    }).then(function (key) {
      state.iv = root.crypto.getRandomValues(new Uint8Array(12));
      state.plain = utf8(JSON.stringify({ v: values }));
      return subtle.encrypt({ name: 'AES-GCM', iv: state.iv, additionalData: aad(req), tagLength: 128 },
        key, state.plain);
    }).then(function (ct) {
      state.plain.fill(0);
      return [PREFIX, req.id, b64uEncode(state.epk), b64uEncode(state.kem.ciphertext), b64uEncode(state.iv),
        b64uEncode(new Uint8Array(ct))].join('.');
    });
  }

  /* ---- the page ---- */

  function strings(doc) {
    var out = {}, k;
    for (k in STRINGS) out[k] = STRINGS[k];
    var block = doc.getElementById('pad-strings');
    if (block) {
      try {
        var own = JSON.parse(block.textContent);
        for (k in own) if (typeof own[k] === 'string' && k in STRINGS) out[k] = own[k];
      } catch (e) { /* keep the defaults */ }
    }
    return out;
  }

  function el(doc, tag, attrs, text) {
    var node = doc.createElement(tag);
    for (var name in attrs || {}) node.setAttribute(name, attrs[name]);
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function clock(seconds, lang) {
    try {
      return new Date(seconds * 1000).toLocaleTimeString(lang ? [lang] : [], { hour: 'numeric', minute: '2-digit' });
    } catch (e) {
      return new Date(seconds * 1000).toTimeString().slice(0, 5);
    }
  }

  function copyToken(nav, tokenPromise) {
    /* Safari keeps the click's permission to write the clipboard only for a write that
     * starts inside the click: hand it the pending text as a promise. */
    if (nav.clipboard && root.ClipboardItem && nav.clipboard.write) {
      try {
        var item = new root.ClipboardItem({
          'text/plain': tokenPromise.then(function (t) { return new Blob([t], { type: 'text/plain' }); })
        });
        return nav.clipboard.write([item]);
      } catch (e) { /* fall through */ }
    }
    if (nav.clipboard && nav.clipboard.writeText) {
      return tokenPromise.then(function (t) { return nav.clipboard.writeText(t); });
    }
    return Promise.reject(new Error('no clipboard'));
  }

  function render(doc, loc, nav) {
    var t = strings(doc);
    var main = doc.getElementById('pad');
    if (!main) return;
    while (main.firstChild) main.removeChild(main.firstChild);
    doc.title = t.title;
    main.appendChild(el(doc, 'h1', {}, t.title));

    var parsed = parse(loc.hash);
    if (parsed.error) {
      main.appendChild(el(doc, 'p', { 'class': 'pad-error', role: 'alert' }, t.bad_link));
      return;
    }
    var req = parsed.req;
    if (parsed.expired) {
      main.appendChild(el(doc, 'p', { 'class': 'pad-error', role: 'alert' }, t.expired));
      return;
    }
    if (!(root.crypto && root.crypto.subtle)) {
      main.appendChild(el(doc, 'p', { 'class': 'pad-error', role: 'alert' }, t.no_crypto));
      return;
    }

    var facts = el(doc, 'dl', { 'class': 'pad-facts' });
    facts.appendChild(el(doc, 'dt', {}, t.site));
    facts.appendChild(el(doc, 'dd', { 'class': 'pad-host', dir: 'ltr' }, req.host));
    if (req.site) {
      facts.appendChild(el(doc, 'dt', {}, t.tab));
      facts.appendChild(el(doc, 'dd', { dir: 'auto' }, req.site));
    }
    if (req.profile) {
      facts.appendChild(el(doc, 'dt', {}, t.profile));
      facts.appendChild(el(doc, 'dd', { dir: 'ltr' }, req.profile.toUpperCase()));
    }
    main.appendChild(facts);
    main.appendChild(el(doc, 'p', { 'class': 'pad-intro' }, t.intro));
    main.appendChild(el(doc, 'p', { 'class': 'pad-expiry' }, t.expires.replace('{time}', clock(req.expires, doc.documentElement.lang))));

    var form = el(doc, 'form', { 'class': 'pad-form', autocomplete: 'on', novalidate: '' });
    var inputs = [];
    req.fields.forEach(function (kind, i) {
      var id = 'pad-' + kind;
      var row = el(doc, 'div', { 'class': 'pad-row' });
      var label = el(doc, 'label', { 'for': id }, t[kind]);
      if (req.labels[i] && req.labels[i].toLowerCase() !== t[kind].toLowerCase()) {
        label.appendChild(el(doc, 'span', { 'class': 'pad-site-label', dir: 'auto' }, req.labels[i]));
      }
      var attrs = { id: id, name: kind, dir: 'ltr', autocapitalize: 'off', autocorrect: 'off', spellcheck: 'false', maxlength: String(MAX_VALUE) };
      if (kind === 'password') {
        attrs.type = 'password';
        attrs.autocomplete = 'current-password';
      } else if (kind === 'code') {
        attrs.type = 'text';
        attrs.autocomplete = 'one-time-code';
      } else {
        attrs.type = 'text';
        attrs.autocomplete = 'username';
      }
      var input = el(doc, 'input', attrs);
      row.appendChild(label);
      row.appendChild(input);
      if (kind === 'password') {
        var toggle = el(doc, 'label', { 'class': 'pad-show' });
        var showBox = el(doc, 'input', { type: 'checkbox' });
        showBox.addEventListener('change', function () { input.type = showBox.checked ? 'text' : 'password'; });
        toggle.appendChild(showBox);
        toggle.appendChild(doc.createTextNode(' ' + t.show));
        row.appendChild(toggle);
      }
      form.appendChild(row);
      inputs.push(input);
    });
    var note = el(doc, 'p', { 'class': 'pad-note', role: 'status', 'aria-live': 'polite' });
    var button = el(doc, 'button', { type: 'button', 'class': 'pad-seal' }, t.seal);
    form.appendChild(button);
    form.appendChild(note);
    main.appendChild(form);

    var done = el(doc, 'section', { 'class': 'pad-done', hidden: '' });
    var doneNote = el(doc, 'p', { 'class': 'pad-done-note', role: 'status', 'aria-live': 'polite' });
    var box = el(doc, 'textarea', { 'class': 'pad-token', readonly: '', rows: '8', dir: 'ltr', spellcheck: 'false', 'aria-label': t.copy });
    var again = el(doc, 'button', { type: 'button', 'class': 'pad-copy' }, t.copy);
    done.appendChild(doneNote);
    done.appendChild(box);
    done.appendChild(again);
    done.appendChild(el(doc, 'p', { 'class': 'pad-cleared' }, t.cleared));
    main.appendChild(done);

    var busy = false;
    function go() {
      if (busy) return;
      var values = inputs.map(function (i) { return i.value; });
      if (values.some(function (v) { return !v.length; })) {
        note.textContent = t.empty;
        return;
      }
      if (Date.now() / 1000 >= req.expires) {
        note.textContent = t.expired;
        return;
      }
      busy = true;
      button.disabled = true;
      button.textContent = t.sealing;
      note.textContent = '';
      var sealed = seal(req, values);
      values = null;
      var copied = copyToken(nav, sealed);
      sealed.then(function (token) {
        inputs.forEach(function (i) { i.value = ''; i.disabled = true; });
        box.value = token;
        form.hidden = true;
        done.hidden = false;
        return copied.then(function () { doneNote.textContent = t.copied; },
          function () { doneNote.textContent = t.copy_failed; });
      }, function () {
        busy = false;
        button.disabled = false;
        button.textContent = t.seal;
        note.textContent = t.failed;
      });
    }
    button.addEventListener('click', go);
    form.addEventListener('submit', function (e) { e.preventDefault(); });
    inputs.forEach(function (input, i) {
      input.addEventListener('keydown', function (e) {
        if (e.key !== 'Enter') return;
        e.preventDefault();
        if (i + 1 < inputs.length) inputs[i + 1].focus();
        else go();
      });
    });
    again.addEventListener('click', function () {
      box.focus();
      box.select();
      var write = nav.clipboard && nav.clipboard.writeText ? nav.clipboard.writeText(box.value) : Promise.reject(new Error('no clipboard'));
      write.then(function () { doneNote.textContent = t.copied_again; }, function () {
        doneNote.textContent = t.copy_failed;
      });
    });
    // No field takes the focus by itself: Chrome on iOS fills a saved password only
    // into a field the person tapped (a focus with a user gesture), so a field this
    // page focused on load would make it refuse ("Not secure").
  }

  root.yarPad = {
    PREFIX: PREFIX, STRINGS: STRINGS, parse: parse, aad: aad, seal: seal, b64uEncode: b64uEncode, b64uDecode: b64uDecode,
    sha3_256: sha3_256, sha3_512: sha3_512, shake128: shake128, shake256: shake256, kemKeyOk: kemKeyOk, encaps: encaps
  };
  if (root.document && root.location) {
    var show = function () { render(root.document, root.location, root.navigator); };
    if (root.document.readyState === 'loading') root.document.addEventListener('DOMContentLoaded', show);
    else show();
    /* a newer link opened in the same tab changes only the #fragment, with no new page */
    root.addEventListener('hashchange', show);
  }
})(typeof window !== 'undefined' ? window : globalThis);
