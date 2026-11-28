/* The page side of the chrome-devtools sign-in pad (reference/pad.md).
 *
 * The person opens a link the computer made for one sign-in tab, types (or autofills) the
 * password here, and gets back a sealed text to paste into the chat. Everything the page
 * needs is in the link's #fragment, which the browser never sends to the server: the
 * request id, the computer's one-time P-256 public key, the site's host, the fields and the
 * expiry. The values are encrypted to that key (ECDH P-256, HKDF-SHA-256, AES-256-GCM, with
 * the id, host, fields and expiry bound in as additional data), so only the computer that
 * made the link can open them, once. The page itself sends nothing anywhere: its
 * Content-Security-Policy allows no connection, and the sealed text leaves only by the
 * clipboard.
 *
 * Plain ES2017 with no dependencies. The interface text comes from the page's
 * <script type="application/json" id="pad-strings"> block, so a published copy can carry
 * its own language with this file unchanged; STRINGS below is the English default.
 * When loaded outside a browser (the tests), it only defines globalThis.yarPad.
 */
(function (root) {
  'use strict';

  var PREFIX = 'yarpad1';
  var KINDS = ['user', 'password', 'code'];
  var ID = /^[A-Za-z0-9_-]{16}$/;
  var KEY = /^[A-Za-z0-9_-]{87}$/;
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

  /* The request in a link's #fragment: {req} or {error: 'link'}; `expired` beside it. */
  function parse(fragment, nowMs) {
    var q = new URLSearchParams(String(fragment || '').replace(/^#/, ''));
    if (q.get('v') !== '1') return { error: 'link' };
    var id = q.get('i') || '';
    var key = q.get('k') || '';
    var host = (q.get('h') || '').toLowerCase();
    var fields = (q.get('f') || '').split(',');
    var expires = Number(q.get('e'));
    if (!ID.test(id) || !KEY.test(key) || !HOST.test(host)) return { error: 'link' };
    if (fields.length < 1 || fields.length > 3) return { error: 'link' };
    for (var i = 0; i < fields.length; i++) {
      if (KINDS.indexOf(fields[i]) < 0 || fields.indexOf(fields[i]) !== i) return { error: 'link' };
    }
    if (!isFinite(expires) || expires <= 0 || Math.floor(expires) !== expires) return { error: 'link' };
    var labels = (q.get('n') || '').split('|');
    var req = {
      id: id,
      key: key,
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

  /* Seal the values (one string per field, in the link's order) to the link's key. */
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
    var curve = { name: 'ECDH', namedCurve: 'P-256' };
    var state = {};
    return subtle.importKey('raw', serverRaw, curve, false, []).then(function (server) {
      state.server = server;
      return subtle.generateKey(curve, true, ['deriveBits']);
    }).then(function (pair) {
      state.pair = pair;
      return subtle.exportKey('raw', pair.publicKey);
    }).then(function (epk) {
      state.epk = new Uint8Array(epk);
      return subtle.deriveBits({ name: 'ECDH', public: state.server }, state.pair.privateKey, 256);
    }).then(function (shared) {
      return subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
    }).then(function (ikm) {
      var info = concat([utf8(PREFIX + ' aes-256-gcm'), serverRaw, state.epk]);
      return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: utf8(req.id), info: info },
        ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    }).then(function (key) {
      state.iv = root.crypto.getRandomValues(new Uint8Array(12));
      state.plain = utf8(JSON.stringify({ v: values }));
      return subtle.encrypt({ name: 'AES-GCM', iv: state.iv, additionalData: aad(req), tagLength: 128 },
        key, state.plain);
    }).then(function (ct) {
      state.plain.fill(0);
      return [PREFIX, req.id, b64uEncode(state.epk), b64uEncode(state.iv), b64uEncode(new Uint8Array(ct))].join('.');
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
    var box = el(doc, 'textarea', { 'class': 'pad-token', readonly: '', rows: '5', dir: 'ltr', spellcheck: 'false', 'aria-label': t.copy });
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

  root.yarPad = { PREFIX: PREFIX, STRINGS: STRINGS, parse: parse, aad: aad, seal: seal, b64uEncode: b64uEncode, b64uDecode: b64uDecode };
  if (root.document && root.location) {
    var show = function () { render(root.document, root.location, root.navigator); };
    if (root.document.readyState === 'loading') root.document.addEventListener('DOMContentLoaded', show);
    else show();
    /* a newer link opened in the same tab changes only the #fragment, with no new page */
    root.addEventListener('hashchange', show);
  }
})(typeof window !== 'undefined' ? window : globalThis);
