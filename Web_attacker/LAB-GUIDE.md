# Web attacker lab — guide

**These apps are intentionally vulnerable. Run them only on your own machine (localhost). Do not expose them to the internet.**

## Running the lab

```bash
cd Web_attacker
npm install
npm start
```

Open the URL printed in the terminal (for example `http://localhost:3000/`). If port 3000 is busy, the server may pick the next free port in range 3000–3019.

---

## XSS lab (`/`)

### What this demonstrates

The home page reads the query parameter **`q`** and places it into the HTML **without proper encoding** in the **“Results for: …”** line. That means user input becomes part of the page **as HTML**, not as inert text.

**Cross-Site Scripting (XSS)** is when that reflected (or stored) input can include **HTML or script** so the **victim’s browser** executes attacker-controlled behavior in the **page’s origin** (session cookies for that site, DOM actions, etc., depending on the app and browser protections).

### How to demonstrate script injection (local PoC only)

1. Start the app and open `/` (with optional `?q=hello`).
2. You should see plain text under **Results for:** — normal reflection.
3. To show that **script can run**, use a **benign proof-of-concept** on **localhost only**, for example:

   ```html
   <script>alert('XSS demo')</script>
   ```

   Enter it in the search box and submit, or set it as the `q` value in the URL (URL-encode if the browser requires it). If the browser executes it, a simple **alert** shows that **user-controlled input** reached the page in a form the browser treats as **active content**.

You can also try harmless **HTML** (for example `<b>Bold</b>`) to show **markup injection** without relying on `<script>`.

### What you’re really showing

- **Weakness:** Echoing user data into HTML **without contextual encoding** (and without a strict **Content Security Policy** that blocks inline script where applicable).
- **Direction of travel:** The server returns HTML; the **browser** parses it—execution happens in the **client**, in that site’s context.
- **Mitigations (summary):** Encode output for the right context (HTML text vs attribute vs URL vs JS), prefer safe APIs (e.g. `textContent` instead of `innerHTML` for user data), use **CSP**, set **HttpOnly** cookies where appropriate, and treat input as **data**, not markup.

Use these tests **only** on this local project. Do not attempt XSS on systems you do not own or lack **written permission** to test.

---

## Eval lab (`/eval-lab`)

### What this demonstrates

The **`/eval-lab`** route passes user-supplied **`code`** into JavaScript **`eval()`** on the **server** (Node.js). That means the string is executed as **full JavaScript** in the **same process** as your app—not as a “safe math expression” language.

### How attackers abuse server-side `eval` (conceptual)

When **attackers control** the string given to `eval`, they get **arbitrary code execution** on the host running Node, within the **permissions of that process**:

1. **Secrets:** Read **`process.env`** (API keys, database URLs, tokens) if present.
2. **Filesystem:** Use **`require('fs')`** (and similar) to **read** or **write** files the process can access—configs, source, keys in bad setups, or tampering with the app.
3. **Commands:** Use **`child_process`** to **spawn** programs—often described as **host takeover** from the app’s perspective, subject to OS user permissions.
4. **Application abuse:** Access in-memory state, twist globals, or subvert behavior for everyone sharing that process.
5. **Pivoting:** Reach **internal** hosts or services the server can reach (databases, admin interfaces on internal networks).

There is no single “magic exploit string”—**any valid JavaScript** that does what the attacker wants is enough. The vulnerability class is **remote code execution (RCE)** when untrusted input reaches `eval`.

### Safer approaches (summary)

- **Do not** feed user input to **`eval`**, **`new Function(...)`**, or loose **`vm`** usage without an extremely tight, audited sandbox—and sandboxes are easy to get wrong.
- For “evaluate an expression,” use a **restricted** approach: a parser that only allows numbers and operators, a vetted math-only library, or a **fixed API** (“add”, “multiply” with validated arguments)—not general-purpose JS execution.

### Using this route safely

Keep **`/eval-lab`** on **localhost** only. On a real network, this pattern is treated as **critical** severity.

---

## Quick reference

| Route        | Risk                          | User-controlled input |
|-------------|-------------------------------|------------------------|
| `/`         | Reflected XSS (browser)       | Query / form: `q`      |
| `/eval-lab` | Server-side code execution    | Query / form: `code`   |
