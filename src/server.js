// ZenGuard backend – serwer aktualizacji bazy wirusów.
// Co UPDATE_INTERVAL_MINUTES pobiera darmowe bazy (abuse.ch, MalShare, VirusShare),
// a aplikacje ZenGuard pobierają je tylko stąd: pełny zrzut raz, potem same różnice.
const http = require('node:http');
const fs = require('node:fs');
const cfg = require('./config');
const store = require('./store');
const { runUpdate, isRunning } = require('./update');
const { log } = require('./util');

// Polityka prywatności (wymagana przez Chrome Web Store i Microsoft Edge Add-ons).
const PRIVACY = `<!doctype html><html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ZenGuard – polityka prywatności / privacy policy</title>
<style>body{font:16px/1.6 "Segoe UI",system-ui,sans-serif;color:#15181c;max-width:760px;margin:0 auto;padding:32px 20px}h1{font-size:30px;margin:0 0 4px}h2{margin-top:34px;font-size:20px}small{color:#5f6670}a{color:#0b8a5f}</style></head><body>
<h1>ZenGuard</h1><small>Polityka prywatności · Privacy policy · ostatnia zmiana / last updated: 2026-12-01</small>
<h2>Polski</h2>
<p><b>Rozszerzenie ZenGuard Web Protection</b> sprawdza adresy otwieranych stron, pytając aplikację ZenGuard działającą na tym samym komputerze (adres <code>http://localhost:47321</code>). Adresy odwiedzanych stron <b>nie są wysyłane do internetu</b>, nie są zapisywane ani udostępniane nikomu.</p>
<p>Rozszerzenie przechowuje lokalnie w przeglądarce wyłącznie: stan połączenia z aplikacją i liczbę zablokowanych stron. Nie używa plików cookie, analityki ani reklam.</p>
<p><b>Aplikacja ZenGuard</b> pobiera z serwera aktualizacji wyłącznie bazę zagrożeń. Serwer przetwarza adres IP tylko w celu ochrony przed nadużyciami (limit zapytań) i go nie przechowuje. Aplikacja nie wysyła informacji o plikach, stronach ani użytkowniku.</p>
<p>Kontakt: <a href="https://discord.gg/U5fzuzbgkF">Discord ZenGuard</a> · <a href="https://github.com/OskarTrzaskawka">github.com/OskarTrzaskawka</a></p>
<h2>English</h2>
<p><b>The ZenGuard Web Protection extension</b> checks the addresses of pages you open by asking the ZenGuard app running on the same computer (<code>http://localhost:47321</code>). Visited addresses are <b>never sent to the internet</b>, stored or shared.</p>
<p>The extension stores only the connection state and the number of blocked pages locally in the browser. It uses no cookies, analytics or ads.</p>
<p><b>The ZenGuard app</b> only downloads the threat database from the update server. The server processes the IP address solely for abuse protection (rate limiting) and does not store it. The app sends no information about files, websites or the user.</p>
<p>Contact: <a href="https://discord.gg/U5fzuzbgkF">ZenGuard Discord</a> · <a href="https://github.com/OskarTrzaskawka">github.com/OskarTrzaskawka</a></p>
</body></html>`;

const hits = new Map();      // limit zapytań per IP (na minutę)
const fullHits = new Map();  // limit pobrań pełnych zrzutów per IP (na godzinę)
setInterval(() => hits.clear(), 60_000).unref();
setInterval(() => fullHits.clear(), 3_600_000).unref();

function send(res, code, body, headers = {}) {
  const data = typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(data), ...headers });
  res.end(data);
}

const server = http.createServer(async (req, res) => {
  try {
    // za Cloudflare prawdziwe IP jest w CF-Connecting-IP, za nginx/Caddy w X-Forwarded-For
    const ip = (req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').toString().split(',')[0].trim();
    const n = (hits.get(ip) || 0) + 1;
    hits.set(ip, n);
    if (n > cfg.rateLimit) return send(res, 429, { error: 'too many requests' }, { 'Retry-After': '60' });

    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/health') {
      return send(res, 200, { ok: true, lastRun: store.state.lastRun, updating: isRunning(), lastError: store.state.lastError });
    }
    if (cfg.accessToken && req.headers['x-zenguard-token'] !== cfg.accessToken) return send(res, 401, { error: 'unauthorized' });

    if (url.pathname === '/v1/manifest') {
      return send(res, 200, await store.manifest(), { 'Cache-Control': 'no-cache' });
    }
    const m = url.pathname.match(/^\/v1\/files\/([^/]+)$/);
    if (m && req.method === 'GET') {
      const p = store.filePath(m[1]);
      if (!p) return send(res, 404, { error: 'not found' });
      if (m[1].includes('-full-')) {
        const f = (fullHits.get(ip) || 0) + 1;
        fullHits.set(ip, f);
        if (f > cfg.fullDownloadsPerHour) return send(res, 429, { error: 'too many full downloads' }, { 'Retry-After': '3600' });
      }
      const st = fs.statSync(p);
      res.writeHead(200, {
        'Content-Type': 'application/gzip',
        'Content-Length': st.size,
        // nazwy paczek zawierają numer, więc treść pod danym adresem się nie zmienia
        'Cache-Control': 'public, max-age=31536000, immutable',
      });
      return fs.createReadStream(p).pipe(res);
    }
    if (url.pathname === '/privacy') {
      const html = PRIVACY;
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': Buffer.byteLength(html) });
      return res.end(html);
    }
    if (url.pathname === '/') {
      return send(res, 200, { name: 'ZenGuard update server', version: '1.0.0', manifest: '/v1/manifest', health: '/health' });
    }
    send(res, 404, { error: 'not found' });
  } catch (e) {
    log('HTTP error', e.message);
    if (!res.headersSent) send(res, 500, { error: 'internal' });
  }
});

async function main() {
  await store.init();
  if (process.argv.includes('--once')) {
    await runUpdate();
    return;
  }
  server.listen(cfg.port, cfg.host, () => log(`ZenGuard backend nasłuchuje na ${cfg.host}:${cfg.port}, aktualizacja co ${cfg.intervalMinutes} min`));

  // pierwsza aktualizacja zaraz po starcie, potem cyklicznie (z drobnym losowym przesunięciem)
  const loop = async () => {
    try { await runUpdate(); } catch (e) { log('Aktualizacja nieudana:', e.message); }
    const jitter = Math.floor(Math.random() * 120_000);
    setTimeout(loop, cfg.intervalMinutes * 60_000 + jitter);
  };
  loop();
}

process.on('SIGTERM', () => { log('Zamykanie…'); server.close(() => process.exit(0)); });
process.on('SIGINT', () => process.exit(0));

main().catch((e) => { console.error(e); process.exit(1); });
