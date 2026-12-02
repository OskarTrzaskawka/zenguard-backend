// ZenGuard backend – serwer aktualizacji bazy wirusów.
// Co UPDATE_INTERVAL_MINUTES pobiera darmowe bazy (abuse.ch, MalShare, VirusShare),
// a aplikacje ZenGuard pobierają je tylko stąd: pełny zrzut raz, potem same różnice.
const http = require('node:http');
const fs = require('node:fs');
const cfg = require('./config');
const store = require('./store');
const { runUpdate, isRunning } = require('./update');
const { log } = require('./util');
const stats = require('./stats');
const feedback = require('./feedback');

// Polityka prywatności (wymagana przez Chrome Web Store i Microsoft Edge Add-ons).
const PRIVACY = `<!doctype html><html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ZenGuard – polityka prywatności / privacy policy</title>
<style>body{font:16px/1.6 "Segoe UI",system-ui,sans-serif;color:#15181c;max-width:760px;margin:0 auto;padding:32px 20px}h1{font-size:30px;margin:0 0 4px}h2{margin-top:34px;font-size:20px}small{color:#5f6670}a{color:#0b8a5f}</style></head><body>
<h1>ZenGuard</h1><small>Polityka prywatności · Privacy policy · ostatnia zmiana / last updated: 2026-12-02</small>
<h2>Polski</h2>
<p><b>Rozszerzenie ZenGuard Web Protection</b> sprawdza adresy otwieranych stron, pytając aplikację ZenGuard działającą na tym samym komputerze (adres <code>http://localhost:47321</code>). Adresy odwiedzanych stron <b>nie są wysyłane do internetu</b>, nie są zapisywane ani udostępniane nikomu.</p>
<p>Rozszerzenie przechowuje lokalnie w przeglądarce wyłącznie: stan połączenia z aplikacją i liczbę zablokowanych stron. Nie używa plików cookie, analityki ani reklam.</p>
<p><b>Aplikacja ZenGuard</b> pobiera z serwera aktualizacji wyłącznie bazę zagrożeń. Serwer nie przechowuje adresu IP. Do publicznych statystyk (liczba aktywnych urządzeń) zapisuje jedynie nieodwracalny skrót adresu (HMAC-SHA256 z tajną solą serwera), usuwany po 30 dniach. Po wykryciu zagrożenia aplikacja wysyła anonimowy sygnał „wykryto zagrożenie” z platformą (Windows / Android) – bez nazwy pliku, skrótu pliku, nazwy wykrycia ani danych użytkownika. Aplikacja nie wysyła informacji o plikach, stronach ani użytkowniku.</p>
<p><b>Program ZenCleaner</b> raz dziennie zgłasza „program uruchomiony” (do liczby aktywnych użytkowników – zapisywany jest tylko nieodwracalny skrót adresu, usuwany po 30 dniach), a po czyszczeniu wysyła samą liczbę zwolnionych bajtów. Bez nazw plików, ścieżek ani danych komputera. Można to wyłączyć w ustawieniach programu.</p>
<p><b>Opinie</b> wysłane z aplikacji (ZenGuard, ZenCleaner) zawierają tylko wpisaną treść, rodzaj (pomysł/błąd/pochwała), wersję aplikacji i systemu, język oraz kontakt – jeśli użytkownik go poda. Serwer przekazuje je autorowi na prywatny kanał Discord i nie zapisuje adresu IP.</p>
<p>Kontakt: <a href="https://discord.gg/U5fzuzbgkF">Discord ZenGuard</a> · <a href="https://github.com/OskarTrzaskawka">github.com/OskarTrzaskawka</a></p>
<h2>English</h2>
<p><b>The ZenGuard Web Protection extension</b> checks the addresses of pages you open by asking the ZenGuard app running on the same computer (<code>http://localhost:47321</code>). Visited addresses are <b>never sent to the internet</b>, stored or shared.</p>
<p>The extension stores only the connection state and the number of blocked pages locally in the browser. It uses no cookies, analytics or ads.</p>
<p><b>The ZenGuard app</b> only downloads the threat database from the update server. The server does not store IP addresses. For public statistics (number of active devices) it keeps only an irreversible hash of the address (HMAC-SHA256 with a secret server salt), deleted after 30 days. When a threat is detected, the app sends an anonymous “threat detected” signal with the platform (Windows / Android) – no file name, file hash, detection name or user data. The app sends no information about files, websites or the user.</p>
<p><b>The ZenCleaner program</b> reports “program started” once a day (for the number of active users – only an irreversible address hash is kept, deleted after 30 days) and, after cleaning, sends only the number of freed bytes. No file names, paths or computer data. This can be turned off in the program settings.</p>
<p><b>Feedback</b> sent from the apps (ZenGuard, ZenCleaner) contains only the typed text, its type (idea/bug/praise), app and OS version, language and a contact – only if the user provides one. The server forwards it to the author's private Discord channel and does not store the IP address.</p>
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
    const platform = /android/i.test(req.headers['user-agent'] || '') || url.searchParams.get('p') === 'android' ? 'android' : 'windows';

    // ---- publiczne statystyki (strona ZenGuard na GitHub Pages) ----
    if (url.pathname === '/v1/stats') {
      return send(res, 200, stats.publicStats(), {
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'public, max-age=60',
      });
    }
    // pobranie ze strony: licznik + przekierowanie do pliku
    const dl = url.pathname.match(/^\/dl\/(windows|android)$/);
    if (dl) {
      stats.download(ip, dl[1]);
      const file = dl[1] === 'android' ? 'ZenGuard-1.0.0.apk' : 'ZenGuard-Setup.exe';
      res.writeHead(302, { Location: cfg.downloadBase + file, 'Cache-Control': 'no-store' });
      return res.end();
    }
    // ZenCleaner: pobranie ze strony, aktywny użytkownik, zwolnione miejsce (same liczby, bez danych komputera)
    const dlc = url.pathname.match(/^\/dl\/cleaner(-android)?$/);
    if (dlc) {
      stats.cleanerDownload(ip, dlc[1] ? 'android' : 'windows');
      res.writeHead(302, { Location: cfg.downloadBase + (dlc[1] ? 'ZenCleaner-1.1.0.apk' : 'ZenCleaner-Setup.exe'), 'Cache-Control': 'no-store' });
      return res.end();
    }
    if (url.pathname === '/v1/cleaner/ping') {
      stats.cleanerSeen(ip);
      res.writeHead(204, { 'Access-Control-Allow-Origin': '*' });
      return res.end();
    }
    if (url.pathname === '/v1/cleaner/freed') {
      const b = Math.max(0, Math.min(Number(url.searchParams.get('b')) || 0, 2 ** 46));
      if (b > 0) stats.cleanerFreed(ip, Math.floor(b));
      res.writeHead(204, { 'Access-Control-Allow-Origin': '*' });
      return res.end();
    }
    // opinia / zgłoszenie błędu z aplikacji → Discord (webhook tylko na serwerze)
    if (url.pathname === '/v1/feedback') {
      const [code, body] = await feedback.handle(req, ip);
      return send(res, code, body);
    }
    // anonimowy sygnał z aplikacji: wykryto zagrożenie (tylko platforma i liczba)
    if (url.pathname === '/v1/threat') {
      const n = Math.max(1, Math.min(20, parseInt(url.searchParams.get('n') || '1', 10) || 1));
      stats.threat(ip, platform, n);
      res.writeHead(204, { 'Access-Control-Allow-Origin': '*' });
      return res.end();
    }

    if (url.pathname === '/health') {
      return send(res, 200, { ok: true, lastRun: store.state.lastRun, updating: isRunning(), lastError: store.state.lastError });
    }
    if (cfg.accessToken && req.headers['x-zenguard-token'] !== cfg.accessToken) return send(res, 401, { error: 'unauthorized' });

    if (url.pathname === '/v1/manifest') {
      stats.seen(ip, platform); // aktywne urządzenie (do statystyk – tylko skrót adresu)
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
      return send(res, 200, { name: 'ZenGuard update server', version: '1.0.0', manifest: '/v1/manifest', stats: '/v1/stats', health: '/health' });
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
  // statystyki zapisywane co 5 minut (i przy każdej aktualizacji bazy)
  setInterval(() => store.save().catch((e) => log('Zapis statystyk:', e.message)), 5 * 60_000).unref();
  server.listen(cfg.port, cfg.host, () => log(`ZenGuard backend nasłuchuje na ${cfg.host}:${cfg.port}, aktualizacja co ${cfg.intervalMinutes} min`));

  // pierwsza aktualizacja zaraz po starcie, potem cyklicznie (z drobnym losowym przesunięciem)
  const loop = async () => {
    try { await runUpdate(); } catch (e) { log('Aktualizacja nieudana:', e.message); }
    const jitter = Math.floor(Math.random() * 120_000);
    setTimeout(loop, cfg.intervalMinutes * 60_000 + jitter);
  };
  loop();
}

process.on('SIGTERM', () => {
  log('Zamykanie…');
  store.save().finally(() => server.close(() => process.exit(0)));
});
process.on('SIGINT', () => process.exit(0));

main().catch((e) => { console.error(e); process.exit(1); });
