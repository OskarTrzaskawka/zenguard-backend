// Jedna runda aktualizacji: VPS pobiera wszystkie źródła i zapisuje nowe paczki dla aplikacji.
const os = require('node:os');
const path = require('node:path');
const fsp = require('node:fs/promises');
const cfg = require('./config');
const store = require('./store');
const { log, download, fetchText, head, openText, lines, splitCsv, isSha256, isMd5 } = require('./util');

const tmpFile = () => path.join(os.tmpdir(), `zg-${Date.now()}-${Math.random().toString(36).slice(2)}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ======================================================================
//  abuse.ch: MalwareBazaar, ThreatFox, URLhaus (CSV)
// ======================================================================

// Próbki na Androida (APK/DEX) trafiają do osobnej bazy dla telefonów, reszta do bazy na komputer.
const isAndroidType = (t) => /^(apk|dex|xapk|apks)$/i.test((t || '').trim());
const isAndroidFamily = (m) => /^apk\./i.test((m || '').trim()); // ThreatFox: "apk.hydra", "win.agenttesla"

async function parseAbuseCsv(file, out) {
  let hashCol = -1, nameCol = -1, typeCol = -1, urlCol = -1, fileTypeCol = -1, familyCol = -1;
  for await (const raw of lines(await openText(file))) {
    const line = raw.trim();
    if (!line) continue;
    if (line[0] === '#') {
      if (/sha256|ioc_value|dateadded/i.test(line)) {
        const h = splitCsv(line.replace(/^#\s*/, '')).map((x) => x.toLowerCase());
        const find = (...n) => { for (const x of n) { const i = h.indexOf(x); if (i >= 0) return i; } return -1; };
        hashCol = find('sha256_hash', 'sha256', 'ioc_value');
        nameCol = find('signature', 'malware_printable');
        typeCol = find('ioc_type');
        urlCol = find('url');
        fileTypeCol = find('file_type_guess', 'file_type');
        familyCol = find('fk_malware', 'malware');
      }
      continue;
    }
    const f = splitCsv(line);
    if (urlCol >= 0) { if (f[urlCol]) out.urls.push(f[urlCol]); continue; }          // URLhaus
    if (typeCol >= 0) {                                                              // ThreatFox
      const t = (f[typeCol] || '').toLowerCase(), v = f[hashCol] || '';
      if (t === 'url') { out.urls.push(v); continue; }
      if (t === 'domain') { out.hosts.push(v.toLowerCase()); continue; }
      if (t === 'ip:port') { out.hosts.push(v.split(':')[0]); continue; }
      if (t === 'md5_hash' && isMd5(v)) { out.md5.push(v.toLowerCase()); continue; }
      if (t !== 'sha256_hash') continue;
    }
    const hash = hashCol >= 0 && isSha256(f[hashCol] || '') ? f[hashCol] : f.find(isSha256);
    if (!hash) continue;
    const entry = [hash, nameCol >= 0 ? f[nameCol] : null];
    const android = (fileTypeCol >= 0 && isAndroidType(f[fileTypeCol])) || (familyCol >= 0 && isAndroidFamily(f[familyCol]));
    (android ? out.android : out.sha).push(entry);
  }
}

async function abuseSource(name, url, out) {
  const t = tmpFile();
  try {
    await download(url, t, name);
    const b = { sha: out.sha.length, android: out.android.length, urls: out.urls.length, hosts: out.hosts.length };
    await parseAbuseCsv(t, out);
    log(`${name}: +${out.sha.length - b.sha} SHA-256 (PC), +${out.android.length - b.android} Android, +${out.urls.length - b.urls} URL, +${out.hosts.length - b.hosts} domen`);
  } finally { await fsp.rm(t, { force: true }); }
}

// ======================================================================
//  MalShare (dzienne listy publiczne + opcjonalnie API z kluczem)
// ======================================================================

async function malShare(out) {
  const s = store.state;
  const index = await fetchText('https://malshare.com/daily/', 'MalShare');
  const days = [...new Set([...index.matchAll(/href="(20\d\d-\d\d-\d\d)\/"/g)].map((m) => m[1]))]
    .sort().reverse().slice(0, cfg.malShareDays)
    .filter((d) => !s.malShareDays.includes(d));
  for (const d of days) {
    const txt = await fetchText(`https://malshare.com/daily/${d}/malshare_fileList.${d}.sha256.txt`, 'MalShare');
    for (const l of txt.split('\n')) { const h = l.trim(); if (isSha256(h)) out.sha.push([h, 'ZG.Malware.Generic']); }
    s.malShareDays.push(d);
    await sleep(500);
  }
  s.malShareDays = s.malShareDays.sort().slice(-90);
  log(`MalShare: ${days.length} nowych dni`);

  if (cfg.malShareKey) {
    const res = await fetch(`https://malshare.com/api.php?api_key=${encodeURIComponent(cfg.malShareKey)}&action=getlist`, { headers: { 'User-Agent': cfg.userAgent } });
    if (!res.ok) throw new Error(`MalShare API: HTTP ${res.status}`);
    const list = await res.json();
    let n = 0;
    for (const x of list) { if (isSha256(x.sha256 || '')) { out.sha.push([x.sha256, 'ZG.Malware.Generic']); n++; } }
    log(`MalShare API: ${n} SHA-256`);
  }
}

// ======================================================================
//  VirusShare (listy MD5)
// ======================================================================

const vsUrl = (n) => `https://virusshare.com/hashfiles/VirusShare_${String(n).padStart(5, '0')}.md5`;

async function virusShare() {
  const vs = store.state.virusShare;
  while (await head(vsUrl(vs.latest + 1))) vs.latest++;
  const from = Math.max(0, vs.latest - cfg.virusShareLists + 1);
  const wanted = [];
  for (let n = vs.latest; n >= from; n--) if (!vs.done.includes(n)) wanted.push(n);
  let added = 0;
  for (const n of wanted) {
    const txt = await fetchText(vsUrl(n), 'VirusShare');
    const hashes = txt.split('\n').map((l) => l.trim().toLowerCase()).filter(isMd5);
    added += await store.addMd5List(hashes);
    vs.done.push(n);
    await store.save();
    log(`VirusShare ${n}: ${hashes.length} MD5`);
    await sleep(1500); // grzecznie wobec serwera VirusShare
  }
  return added;
}

// ======================================================================
//  AlienVault OTX (opcjonalnie, klucz OTX_KEY)
// ======================================================================

async function otx(out) {
  const s = store.state;
  const since = s.otxSince || new Date(Date.now() - cfg.otxDays * 864e5).toISOString();
  let url = `https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=${encodeURIComponent(since)}`;
  let pages = 0, n = 0;
  const started = new Date().toISOString();
  while (url && pages < 300) {
    const res = await fetch(url, { headers: { 'X-OTX-API-KEY': cfg.otxKey, 'User-Agent': cfg.userAgent } });
    if (!res.ok) throw new Error(`OTX: HTTP ${res.status}`);
    const j = await res.json();
    for (const p of j.results || []) {
      for (const i of p.indicators || []) {
        const t = i.type, v = String(i.indicator || '').trim();
        if (t === 'FileHash-SHA256' && isSha256(v)) { out.sha.push([v, 'ZG.Malware.Generic']); n++; }
        else if (t === 'FileHash-MD5' && isMd5(v)) { out.md5.push(v.toLowerCase()); n++; }
        else if (t === 'domain' || t === 'hostname') { out.hosts.push(v.toLowerCase()); n++; }
        else if (t === 'URL') { out.urls.push(v); n++; }
      }
    }
    url = j.next || null;
    pages++;
    await sleep(300);
  }
  s.otxSince = started;
  log(`AlienVault OTX: ${n} wskaźników (${pages} stron)`);
}

// ======================================================================
//  MalwareBazaar API: ostatnie próbki APK / DEX (baza dla telefonów)
// ======================================================================

async function bazaarAndroid(out) {
  let n = 0;
  for (const type of ['apk', 'dex']) {
    const res = await fetch('https://mb-api.abuse.ch/api/v1/', {
      method: 'POST',
      headers: { 'Auth-Key': cfg.abuseKey, 'User-Agent': cfg.userAgent, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ query: 'get_file_type', file_type: type, limit: '1000' }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const j = await res.json();
    if (j.query_status !== 'ok') continue; // np. "no_results"
    for (const d of j.data || []) {
      if (isSha256(d.sha256_hash || '')) { out.android.push([d.sha256_hash, d.signature || 'ZG.Malware.Generic']); n++; }
    }
    await sleep(1000);
  }
  log(`MalwareBazaar Android (API): ${n} próbek APK/DEX`);
}

// ======================================================================
//  Hybrid Analysis (opcjonalnie, klucz HYBRID_ANALYSIS_KEY)
// ======================================================================

async function hybridAnalysis(out) {
  const res = await fetch('https://hybrid-analysis.com/api/v2/feed/latest', {
    headers: { 'api-key': cfg.hybridKey, 'User-Agent': 'Falcon Sandbox', accept: 'application/json' },
  });
  if (!res.ok) throw new Error(`Hybrid Analysis: HTTP ${res.status}`);
  const j = await res.json();
  let n = 0;
  for (const d of j.data || []) {
    const malicious = d.threat_level_human === 'malicious' || d.verdict === 'malicious' || (d.threat_score ?? 0) >= 70;
    if (!malicious || !isSha256(d.sha256 || '')) continue;
    const android = /android|apk/i.test(`${d.type || ''} ${d.type_short || ''} ${d.environment_description || ''}`);
    (android ? out.android : out.sha).push([d.sha256, d.vx_family || 'ZG.Malware.Generic']);
    n++;
  }
  log(`Hybrid Analysis: ${n} SHA-256`);
}

// ======================================================================
//  Listy stron (ochrona WWW): CERT Polska, Phishing Army, OpenPhish, Blocklist Project, botnety
// ======================================================================

async function webList(name, url, kind, out) {
  const txt = await fetchText(url, name);
  let n = 0;
  for (const raw of txt.split('\n')) {
    let l = raw.trim();
    if (!l || l[0] === '#' || l[0] === '!' || l[0] === ';') continue;
    const parts = l.split(/\s+/);
    if (parts.length > 1 && /^(0\.0\.0\.0|127\.0\.0\.1)$/.test(parts[0])) l = parts[1]; // format hosts
    else l = parts[0];
    if (kind === 'url') out.urls.push(l); else out.hosts.push(l.toLowerCase());
    n++;
  }
  log(`${name}: ${n}`);
}

// ======================================================================

let running = false;

async function runUpdate() {
  if (running) return { skipped: true };
  running = true;
  const s = store.state;
  const out = { sha: [], android: [], md5: [], urls: [], hosts: [] };
  const errors = [];
  const step = async (name, fn) => {
    try { await fn(); } catch (e) { errors.push(`${name}: ${e.message}`); log(`BŁĄD ${name}: ${e.message}`); }
  };
  try {
    // --- pliki ---
    if (cfg.abuseKey) {
      const k = encodeURIComponent(cfg.abuseKey);
      // Pełny eksport pobieramy, dopóki nie uda się raz dla bazy PC i raz dla bazy Android
      // (flaga ustawiana dopiero PO udanym pobraniu – limit 429 od abuse.ch = ponowna próba w następnej rundzie).
      await step('MalwareBazaar', async () => {
        const full = !s.bazaarFullDone || !s.bazaarAndroidDone;
        await abuseSource('MalwareBazaar', `https://mb-api.abuse.ch/v2/files/exports/${k}/${full ? 'full.csv.zip' : 'recent.csv'}`, out);
        s.bazaarFullDone = true;
        if (full) s.bazaarAndroidDone = true;
      });
      await step('ThreatFox', async () => {
        const full = !s.threatFoxFullDone || !s.threatFoxAndroidDone;
        await abuseSource('ThreatFox', `https://threatfox-api.abuse.ch/v2/files/exports/${k}/${full ? 'full.csv.zip' : 'recent.csv'}`, out);
        s.threatFoxFullDone = true;
        if (full) s.threatFoxAndroidDone = true;
      });
      // najnowsze próbki na Androida z API MalwareBazaar – baza telefonu rośnie od razu, niezależnie od eksportów
      await step('MalwareBazaar Android', () => bazaarAndroid(out));
      await step('URLhaus', () => abuseSource('URLhaus', `https://urlhaus-api.abuse.ch/v2/files/exports/${k}/recent.csv`, out));
    } else {
      log('UWAGA: brak ABUSECH_KEY – pomijam MalwareBazaar, ThreatFox i URLhaus');
    }
    await step('MalShare', () => malShare(out));
    if (cfg.otxKey) await step('AlienVault OTX', () => otx(out));
    if (cfg.hybridKey) await step('Hybrid Analysis', () => hybridAnalysis(out));

    // --- strony WWW ---
    if (cfg.webCertPl) await step('CERT Polska', () => webList('CERT Polska', 'https://hole.cert.pl/domains/v2/domains.txt', 'host', out));
    if (cfg.webPhishingArmy) await step('Phishing Army', () => webList('Phishing Army', 'https://phishing.army/download/phishing_army_blocklist.txt', 'host', out));
    if (cfg.webOpenPhish) await step('OpenPhish', () => webList('OpenPhish', 'https://openphish.com/feed.txt', 'url', out));
    if (cfg.webBlocklistProject) {
      await step('Blocklist Project (phishing)', () => webList('Blocklist Project phishing', 'https://blocklistproject.github.io/Lists/alt-version/phishing-nl.txt', 'host', out));
      await step('Blocklist Project (ransomware)', () => webList('Blocklist Project ransomware', 'https://blocklistproject.github.io/Lists/alt-version/ransomware-nl.txt', 'host', out));
    }
    if (cfg.webBigMalwareList) await step('Blocklist Project (malware)', () => webList('Blocklist Project malware', 'https://blocklistproject.github.io/Lists/alt-version/malware-nl.txt', 'host', out));
    if (cfg.webBotnetIps) {
      await step('Feodo Tracker', () => webList('Feodo Tracker', 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt', 'host', out));
      await step('Emerging Threats', () => webList('Emerging Threats', 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt', 'host', out));
    }

    // --- zapis ---
    const addedSha = await store.addSha(out.sha);
    const addedAndroid = await store.addAndroid(out.android);
    let addedMd5 = 0;
    if (out.md5.length) addedMd5 += await store.addMd5List([...new Set(out.md5)]);
    if (out.urls.length || out.hosts.length) await store.setWeb(out.urls, out.hosts);
    await step('VirusShare', async () => { addedMd5 += await virusShare(); });
    await store.finishMd5();

    s.lastRun = new Date().toISOString();
    s.lastError = errors.length ? errors.join(' | ') : null;
    await store.save();
    log(`Aktualizacja: PC +${addedSha} SHA-256, +${addedMd5} MD5 · Android +${addedAndroid} (razem ${s.android.count}) · WWW ${s.web.count}, błędy: ${errors.length}`);
    return { addedSha, addedAndroid, addedMd5, errors };
  } finally { running = false; }
}

module.exports = { runUpdate, isRunning: () => running };
