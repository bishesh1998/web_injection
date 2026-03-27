/**
 * Intentionally vulnerable local labs only (XSS + eval) — do not expose publicly.
 * Run: npm install && npm start
 * If 3000 is taken, the server tries 3001, 3002, … unless PORT is set explicitly.
 */

const express = require('express');
const util = require('util');

const app = express();
const PORT_ENV = process.env.PORT;
const MAX_FALLBACK_PORT = 3019;

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

app.get('/', (req, res) => {
  const q = req.query.q ?? '';
  // Intentionally unescaped: demonstrates reflected XSS when q contains HTML/JS.
  res.type('html').send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>XSS lab (local only)</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 40rem; margin: 2rem auto; padding: 0 1rem; }
    .warn { background: #422; color: #fcc; padding: 1rem; border-radius: 6px; margin-bottom: 1.5rem; }
    .muted { color: #666; font-size: 0.9rem; }
  </style>
</head>
<body>
  <div class="warn">
    <strong>Intentionally vulnerable XSS lab.</strong>
    For local learning only — do not expose to the internet.
  </div>
  <h1>Search (reflected)</h1>
  <p class="muted">Query param: <code>q</code> · <a href="/eval-lab">eval() lab</a></p>
  <form method="get" action="/">
    <label for="q">Search</label>
    <input id="q" name="q" type="text" value="${q.replace(/"/g, '&quot;')}" size="40" autocomplete="off">
    <button type="submit">Go</button>
  </form>
  <p>Results for: ${q}</p>
</body>
</html>`);
});

app.get('/eval-lab', (req, res) => {
  const raw = req.query.code ?? '';
  let displayed;
  let threw = false;
  if (raw === '') {
    displayed = 'Submit a <code>code</code> query parameter to evaluate (e.g. <code>2 + 2</code>).';
  } else {
    try {
      // Intentionally unsafe: eval runs arbitrary Node code with process privileges.
      const result = eval(raw); // eslint-disable-line no-eval
      displayed = util.inspect(result, { depth: 3, colors: false });
    } catch (err) {
      threw = true;
      displayed = err.message;
    }
  }
  const codeValue = escapeHtml(raw);
  const resultBlock = escapeHtml(displayed);
  res.type('html').send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>eval lab (local only)</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 40rem; margin: 2rem auto; padding: 0 1rem; }
    .warn { background: #422; color: #fcc; padding: 1rem; border-radius: 6px; margin-bottom: 1.5rem; }
    .muted { color: #666; font-size: 0.9rem; }
    pre { background: #eee; padding: 1rem; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
    .bad { color: #800; }
  </style>
</head>
<body>
  <div class="warn">
    <strong>Intentionally unsafe <code>eval()</code> on the server.</strong>
    User-controlled input becomes code: attackers can run arbitrary Node.js on the machine that hosts this app. Local lab only.
  </div>
  <p class="muted"><a href="/">XSS lab</a> · query param: <code>code</code></p>
  <h1>Dynamic evaluation (<code>eval</code>)</h1>
  <form method="get" action="/eval-lab">
    <label for="code">Expression / code</label><br>
    <textarea id="code" name="code" rows="3" cols="48" autocomplete="off">${escapeHtml(raw)}</textarea><br>
    <button type="submit">Evaluate</button>
  </form>
  <p class="muted">Submitted <code>code</code> (escaped for display):</p>
  <pre>${codeValue}</pre>
  <p class="muted">${threw ? 'Thrown:' : 'Result (inspect):'}</p>
  <pre class="${threw ? 'bad' : ''}">${resultBlock}</pre>
</body>
</html>`);
});

function listen(port) {
  const server = app.listen(port, () => {
    console.log(`Lab listening at http://localhost:${port}/ (XSS: /, eval: /eval-lab)`);
  });
  server.on('error', (err) => {
    if (err.code !== 'EADDRINUSE') {
      throw err;
    }
    if (PORT_ENV != null && PORT_ENV !== '') {
      console.error(
        `Port ${port} is already in use (PORT=${PORT_ENV}).\n` +
          'Stop the other process or run: PORT=3001 npm start'
      );
      process.exit(1);
    }
    if (port >= MAX_FALLBACK_PORT) {
      console.error(`No free port between 3000 and ${MAX_FALLBACK_PORT}.`);
      process.exit(1);
    }
    listen(port + 1);
  });
}

listen(PORT_ENV != null && PORT_ENV !== '' ? Number(PORT_ENV) : 3000);
