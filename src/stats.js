// Publiczne statystyki ZenGuard: aktywne urządzenia, pobrania, wykryte zagrożenia, wielkość baz.
//
// Prywatność: adres IP NIGDY nie jest zapisywany. Do liczenia unikalnych urządzeń używamy
// skrótu HMAC-SHA256(adres IP, tajna sól serwera) obciętego do 12 znaków – nie da się z niego odtworzyć adresu.
// Skróty trzymamy tylko z ostatnich 30 dni (potem znikają), a dla starszych dni zostaje sama liczba.
const crypto = require('node:crypto');
const store = require('./store');

const DAYS = 30;
const day = (d = new Date()) => d.toISOString().slice(0, 10);

function s() {
  const st = store.state;
  if (!st.stats) st.stats = {};
  const x = st.stats;
  x.salt ||= crypto.randomBytes(32).toString('hex');
  x.downloads ||= { windows: 0, android: 0 };
  x.threats ||= { windows: 0, android: 0 };
  x.days ||= {};          // { "2026-12-02": { windows: [skróty], android: [skróty] } }
  x.dlSeen ||= {};        // { "2026-12-02": [skrót:platforma] } – jedno pobranie na urządzenie dziennie
  x.history ||= {};       // { "2026-12-02": { windows: n, android: n } } – same liczby, na zawsze
  // ZenCleaner: osobne liczniki (te same zasady prywatności)
  x.cleaner ||= {};
  x.cleaner.downloads ||= 0;
  x.cleaner.freedBytes ||= 0;
  x.cleaner.cleanups ||= 0;
  x.cleaner.days ||= {};  // { "2026-12-02": [skróty] }
  return x;
}

const anon = (ip) => crypto.createHmac('sha256', s().salt).update(ip || '?').digest('hex').slice(0, 12);

function prune() {
  const x = s();
  const keep = new Set(Array.from({ length: DAYS }, (_, i) => day(new Date(Date.now() - i * 864e5))));
  for (const k of Object.keys(x.days)) if (!keep.has(k)) delete x.days[k];
  for (const k of Object.keys(x.dlSeen)) if (!keep.has(k)) delete x.dlSeen[k];
  for (const k of Object.keys(x.cleaner.days)) if (!keep.has(k)) delete x.cleaner.days[k];
}

/** Aplikacja pobrała manifest = urządzenie było dziś aktywne. */
function seen(ip, platform) {
  const x = s();
  const d = day();
  const today = (x.days[d] ||= { windows: [], android: [] });
  const list = today[platform] || (today[platform] = []);
  const h = anon(ip);
  if (!list.includes(h)) {
    list.push(h);
    (x.history[d] ||= { windows: 0, android: 0 })[platform] = list.length;
  }
}

/** Pobranie instalatora ze strony – liczone raz na urządzenie dziennie (odświeżanie nie nabija licznika). */
function download(ip, platform) {
  const x = s();
  const d = day();
  const seenToday = (x.dlSeen[d] ||= []);
  const key = `${anon(ip)}:${platform}`;
  if (seenToday.includes(key)) return;
  seenToday.push(key);
  x.downloads[platform] = (x.downloads[platform] || 0) + 1;
}

// ---------------- ZenCleaner ----------------

/** Program ZenCleaner uruchomiony (raz dziennie) = aktywny użytkownik. */
function cleanerSeen(ip) {
  const x = s();
  const list = (x.cleaner.days[day()] ||= []);
  const h = anon(ip);
  if (!list.includes(h)) list.push(h);
}

/** Pobranie instalatora ZenCleaner ze strony – raz na urządzenie dziennie. */
function cleanerDownload(ip, platform = 'windows') {
  const x = s();
  const seenToday = (x.dlSeen[day()] ||= []);
  const key = `${anon(ip)}:cleaner-${platform}`;
  if (seenToday.includes(key)) return;
  seenToday.push(key);
  x.cleaner.downloads += 1;
  x.cleaner.byPlatform ||= { windows: 0, android: 0 };
  x.cleaner.byPlatform[platform] = (x.cleaner.byPlatform[platform] || 0) + 1;
}

const freedHits = new Map(); // limit na urządzenie na godzinę: 10 zgłoszeń i 500 GB (ochrona przed nabijaniem)
setInterval(() => freedHits.clear(), 3_600_000).unref();

/** Anonimowy sygnał: zwolniono N bajtów (bez nazw plików, ścieżek ani danych komputera). */
function cleanerFreed(ip, bytes) {
  const h = anon(ip);
  const used = freedHits.get(h) || { n: 0, b: 0 };
  if (used.n >= 10) return;
  const b = Math.max(0, Math.min(bytes, 500 * 2 ** 30 - used.b));
  freedHits.set(h, { n: used.n + 1, b: used.b + b });
  const x = s();
  x.cleaner.freedBytes += b;
  x.cleaner.cleanups += 1;
}

const threatHits = new Map(); // limit zgłoszeń na urządzenie na godzinę (ochrona przed nabijaniem)
setInterval(() => threatHits.clear(), 3_600_000).unref();

/** Anonimowy sygnał z aplikacji: wykryto zagrożenie (bez nazwy pliku, skrótu ani nazwy wykrycia). */
function threat(ip, platform, count) {
  const h = anon(ip);
  const used = threatHits.get(h) || 0;
  const n = Math.max(0, Math.min(count, 20 - used));
  if (n === 0) return;
  threatHits.set(h, used + n);
  const x = s();
  x.threats[platform] = (x.threats[platform] || 0) + n;
}

function publicStats() {
  prune();
  const x = s();
  const st = store.state;
  const uniq = (platform) => {
    const all = new Set();
    for (const v of Object.values(x.days)) for (const h of v[platform] || []) all.add(h);
    return all.size;
  };
  const today = x.days[day()] || { windows: [], android: [] };
  const win30 = uniq('windows'), and30 = uniq('android');
  return {
    devices: {
      today: (today.windows?.length || 0) + (today.android?.length || 0),
      last30Days: win30 + and30,
      windows30: win30,
      android30: and30,
    },
    downloads: { windows: x.downloads.windows || 0, android: x.downloads.android || 0, total: (x.downloads.windows || 0) + (x.downloads.android || 0) },
    threatsBlocked: { windows: x.threats.windows || 0, android: x.threats.android || 0, total: (x.threats.windows || 0) + (x.threats.android || 0) },
    database: {
      pc: (st.sha?.count || 0) + (st.md5?.count || 0),
      android: st.android?.count || 0,
      websites: st.web?.count || 0,
    },
    lastUpdate: st.lastRun,
    cleaner: (() => {
      const all = new Set();
      for (const v of Object.values(x.cleaner.days)) for (const h of v) all.add(h);
      return {
        downloads: x.cleaner.downloads,
        downloadsWindows: x.cleaner.byPlatform?.windows || 0,
        downloadsAndroid: x.cleaner.byPlatform?.android || 0,
        today: (x.cleaner.days[day()] || []).length,
        last30Days: all.size,
        freedBytes: x.cleaner.freedBytes,
        cleanups: x.cleaner.cleanups,
      };
    })(),
  };
}

module.exports = { seen, download, threat, publicStats, cleanerSeen, cleanerDownload, cleanerFreed };
