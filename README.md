# pad

The sign-in pad page. When a session on one of Ali's computers needs a website password while Ali is on the phone, it sends a link to this page; the page locks what he types for that one sign-in tab, and he pastes the locked text back into the chat, where yar's `pad-hook` types it into the tab. How it works and what protects what: yar, `skills/chrome-devtools/reference/pad.md`.

- `index.html` is the Persian page. `pad.js` and `pad.css` are yar's own files from `skills/chrome-devtools/assets/pad/`, byte for byte: while they differ from the installed yar's, `pad.sh new` makes no link and `pad.sh check` says which file differs.
- After a yar release that changes either file, copy the two files from yar, commit and push, then run `pad.sh check`.
- GitHub Pages serves it from `main:/` at `https://rajool.github.io/pad/` (`.nojekyll` keeps Jekyll out of it).
- The page holds no data and no key, sends nothing anywhere (its Content-Security-Policy allows no connection), and is `noindex`.
