# How Web_defense mitigates Web_attacker

This document maps each intentional weakness in **Web_attacker** to the corresponding fix in **Web_defense**. Both projects use the same URL paths (**`/ `** and **`/eval-lab`**) so you can run them on different ports and compare behavior.

Companion material for the vulnerable app: [Web_attacker/LAB-GUIDE.md](../Web_attacker/LAB-GUIDE.md) (if your copies live side by side under `Projects/`).

---

## Issue 1 — Reflected XSS on `/` (`q` echoed into HTML)

### What Web_attacker does wrong

- The query parameter **`q`** is concatenated into the HTML response **without encoding** in the “Results for: …” line (and the reflection is attacker-controlled markup).
- The browser parses that response as HTML, so strings that look like tags or script can change structure or execute script in the page’s origin.

### How Web_defense fixes it

| Mitigation | What it does |
|------------|----------------|
| **HTML encoding** | **`escapeHtml()`** turns `&`, `<`, `>`, `"`, and `'` into character references so user input is treated as **text**, not markup. **`q`** is encoded everywhere it is embedded: the **results line** and the **`value`** attribute of the search input (see [`server.js`](server.js)). |
| **Content-Security-Policy (CSP)** | Responses include a **narrow CSP** (`default-src 'self'`, no inline script sources, `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`). That is **defense in depth**: even a missed encoding elsewhere is less likely to turn into executed script. |
| **`X-Content-Type-Options: nosniff`** | Reduces risk of the browser **sniffing** a non-HTML response as HTML. |

Together, **context-appropriate output encoding** is the primary fix; **CSP** and **nosniff** add layered protection.

### How to see the difference

- On **Web_attacker**, try `q` containing `<script>…</script>` or `<b>…</b>`: markup/script can run or render as HTML.
- On **Web_defense**, the same input appears as **literal characters** in the page (safe text), and CSP aligns with the app not relying on inline script.

---

## Issue 2 — Server-side code execution via `eval()` on `/eval-lab` (`code`)

### What Web_attacker does wrong

- User-supplied **`code`** is passed to JavaScript **`eval()`** on the **server**.
- **`eval`** executes **arbitrary JavaScript** in the Node process: access to **`require`**, **`process`**, filesystem APIs, **`child_process`**, etc.—i.e. **remote code execution** when an attacker controls that string.

### How Web_defense fixes it

| Mitigation | What it does |
|------------|----------------|
| **No `eval()` on user input** | The server does **not** interpret `code` as JavaScript. |
| **Math-only parser** | **`expr-eval`**’s **`Parser#evaluate()`** accepts a **restricted expression grammar** (numbers, operators, parentheses, defined functions like `sqrt` / `sin`). It is **not** a general JavaScript engine: identifiers such as **`require`** are unknown variables and evaluation **fails safely** instead of running system code. |
| **Output encoding for the result page** | The submitted expression and the **result / error message** are passed through **`escapeHtml()`** before insertion into HTML, so the mitigated app does not introduce a **second-order XSS** when displaying outputs. |

### How to see the difference

- On **Web_attacker**, `code` can be valid Node/JS (dangerous).
- On **Web_defense**, only **mathematical** inputs succeed (e.g. `2+2`, `sqrt(16)`). Inputs that are valid JS but not valid math expressions for the parser (e.g. anything involving `require`) are **rejected** with a parser/eval error, not executed.

---

## Running both projects

```bash
# Terminal A — vulnerable (example)
cd Web_attacker && npm start

# Terminal B — mitigated (use another port)
cd Web_defense && PORT=3010 npm start
```

Then compare **`http://localhost:3000/`** vs **`http://localhost:3010/`** (ports may differ on your machine).

---

## Limits and notes

- **Encoding** must match **context** (HTML text, attribute, URL, CSS, JS). This app uses one **`escapeHtml`** for HTML text and double-quoted attributes; other contexts need different rules.
- **CSP** must be tuned to your real app (third-party scripts, nonces/hashes if you need inline script).
- **`expr-eval`** solves “calculator / formula” use cases; for other domains use **purpose-built parsers** or **allowlisted operations**, not **`eval`** or a full language runtime on untrusted input.
