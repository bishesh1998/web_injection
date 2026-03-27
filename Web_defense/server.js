/**
 * Web_defense — mitigations for Web_attacker labs:
 * 1) Reflected XSS: contextual HTML encoding + CSP (defense in depth).
 * 2) eval(userInput): replaced with expr-eval (math-only; not arbitrary JS).
 *
 * Run: npm install && npm start
 */

const express = require('express');
const { Parser } = require('expr-eval');

const app = express();
const PORT_ENV = process.env.PORT;
const MAX_FALLBACK_PORT = 3019;

const mathParser = new Parser();

/** Escape user data embedded in HTML text nodes and quoted attributes. */
function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Narrow CSP: no inline script; pages are static template + escaped text only. */
function securityHeaders(_req, res, next) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
}

app.use(securityHeaders);

app.get('/', (req, res) => {
  const q = req.query.q ?? '';
  const qSafe = escapeHtml(q);
  res.type('html').send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Search (mitigated XSS)</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 40rem; margin: 2rem auto; padding: 0 1rem; }
    .okmsg { background: #243; color: #cfc; padding: 1rem; border-radius: 6px; margin-bottom: 1.5rem; }
    .muted { color: #666; font-size: 0.9rem; }
  </style>
</head>
<body>
  <div class="okmsg">
    <strong>Mitigation:</strong> user input is HTML-encoded before insertion.
    CSP blocks inline scripts. Compare with Web_attacker <code>/</code>.
  </div>
  <h1>Search (reflected, safe)</h1>
  <p class="muted">Query param: <code>q</code> · <a href="/eval-lab">expression lab (no eval)</a></p>
  <form method="get" action="/">
    <label for="q">Search</label>
    <input id="q" name="q" type="text" value="${qSafe}" size="40" autocomplete="off">
    <button type="submit">Go</button>
  </form>
  <p>Results for: ${qSafe}</p>
</body>
</html>`);
});

app.get('/eval-lab', (req, res) => {
  const raw = req.query.code ?? '';
  let resultText;
  let isError = false;

  if (raw === '') {
    resultText =
      'Submit a code field with a mathematical expression (e.g. 2 + 2, sqrt(16)).';
  } else {
    try {
      // Mitigation: math-only evaluation — not JavaScript eval().
      const value = mathParser.evaluate(raw);
      resultText =
        typeof value === 'number' && Number.isFinite(value)
          ? String(value)
          : JSON.stringify(value);
    } catch (err) {
      isError = true;
      resultText = err.message;
    }
  }

  const codeSafe = escapeHtml(raw);
  const resultSafe = escapeHtml(resultText);

  res.type('html').send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Expression lab (mitigated)</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 40rem; margin: 2rem auto; padding: 0 1rem; }
    .okmsg { background: #243; color: #cfc; padding: 1rem; border-radius: 6px; margin-bottom: 1.5rem; }
    .muted { color: #666; font-size: 0.9rem; }
    pre { background: #eee; padding: 1rem; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
    .bad { color: #800; }
  </style>
</head>
<body>
  <div class="okmsg">
    <strong>Mitigation:</strong> no <code>eval()</code>. Expressions run through <code>expr-eval</code> (math only).
    <code>require</code>, statements, and arbitrary JS are rejected. Compare with Web_attacker <code>/eval-lab</code>.
  </div>
  <p class="muted"><a href="/">Search lab</a> · query param: <code>code</code></p>
  <h1>Safe expression evaluation</h1>
  <form method="get" action="/eval-lab">
    <label for="code">Expression (numbers, + − * / ^, parentheses, <code>sqrt</code>, <code>sin</code>, …)</label><br>
    <textarea id="code" name="code" rows="3" cols="48" autocomplete="off">${codeSafe}</textarea><br>
    <button type="submit">Evaluate</button>
  </form>
  <p class="muted">Submitted expression (escaped for display):</p>
  <pre>${codeSafe}</pre>
  <p class="muted">${isError ? 'Parse/eval error:' : 'Result:'}</p>
  <pre class="${isError ? 'bad' : ''}">${resultSafe}</pre>
</body>
</html>`);
});

function listen(port) {
  const server = app.listen(port, () => {
    console.log(`Web_defense listening at http://localhost:${port}/ (search: /, math: /eval-lab)`);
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
