// Jedna runda aktualizacji: pobiera wszystkie darmowe źródła i zapisuje nowe paczki.
const os = require('node:os');
const path = require('node:path');
const fsp = require('node:fs/promises');
const cfg = require('./config');
const store = require('./store');
const { log, download, fetchText, head, openText, lines, splitCsv, isSha256, isMd5 } = require('./util');

const tmpFile = () => path.join(os.tmpdir(), `zg-${Date.now()}-${Math.random().toString(36).slice(2)}`);

/** Parsuje CSV abuse.ch. Zwraca hashe SHA-256 oraz (dla ThreatFox/URLhaus) adresy i domeny. */
async function parseAbuseCsv(file, out) {
  let hashCol = -1, nameCol = -1, typeCol = -1, urlCol = -1;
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
      }
      continue;
    }
    const f = splitCsv(line);
    if (urlCol >= 0) { if (f[urlCol]) out.urls.push(f[urlCol]); continue; }           // URLhaus
    if (typeCol >= 0) {                                                               // ThreatFox
      const t = (f[typeCol] || '').toLowerCase(), v = f[hashCol] || '';
      if (t === 'url') { out.urls.push(v); continue; }
      if (t === 'domain') { out.hosts.push(v.toLowerCase()); continue; }
      if (t !== 'sha256_hash') continue;
    }
    const hash = hashCol >= 0 && isSha256(f[hashCol] || '') ? f[hashCol] : f.find(isSha256);
    if (hash) out.sha.push([hash, nameCol >= 0 ? f[nameCol] : null]);
  }
}

async function abuseSource(name, url, out) {
  const t = tmpFile();
  try {
    await download(url, t, name);
    const before = out.sha.length;
    await parseAbuseCsv(t, out);
    log(`${name}: ${out.sha.length - before} hashy`);
  } finally { await fsp.rm(t, { force: true }); }
}

async function malShare(out) {
  const s = store.state;
  const index = await fetchText('https://malshare.com/daily/', 'MalShare');
  const days = [...new Set([...index.matchAll(/href="(20\d\d-\d\d-\d\d)\/"/g)].map((m) => m[1]))]
    .sort().reverse().slice(0, cfg.malShareDays)
    .filter((d) => !s.malShareDays.includes(d));
  for (const d of days) {
    const txt = await fetchText(`https://malshare.com/daily/${d}/malshare_fileList.${d}.sha256.txt`, 'MalShare');
    for (const l of txt.split('\n')) { const h = l.trim(); if (isSha256(h)) out.sha.push([h, 'MalShare.Malware']); }
    s.malShareDays.push(d);
  }
  s.malShareDays = s.malShareDays.sort().slice(-90);
  log(`MalShare: ${days.length} nowych dni`);
}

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
    await new Promise((r) => setTimeout(r, 1500)); // grzecznie wobec serwera VirusShare
  }
  if (wanted.length) await store.finishMd5();
  return added;
}

let running = false;

async function runUpdate() {
  if (running) return { skipped: true };
  running = true;
  const s = store.state;
  const out = { sha: [], urls: [], hosts: [] };
  const errors = [];
  const step = async (name, fn) => { try { await fn(); } catch (e) { errors.push(`${name}: ${e.message}`); log(`BŁĄD ${name}: ${e.message}`); } };
  try {
    if (cfg.abuseKey) {
      const k = encodeURIComponent(cfg.abuseKey);
      await step('MalwareBazaar', async () => {
        await abuseSource('MalwareBazaar', `https://mb-api.abuse.ch/v2/files/exports/${k}/${s.bazaarFullDone ? 'recent.csv' : 'full.csv.zip'}`, out);
        s.bazaarFullDone = true;
      });
      await step('ThreatFox', async () => {
        await abuseSource('ThreatFox', `https://threatfox-api.abuse.ch/v2/files/exports/${k}/${s.threatFoxFullDone ? 'recent.csv' : 'full.csv.zip'}`, out);
        s.threatFoxFullDone = true;
      });
      await step('URLhaus', () => abuseSource('URLhaus', `https://urlhaus-api.abuse.ch/v2/files/exports/${k}/recent.csv`, out));
    } else {
      log('UWAGA: brak ABUSECH_KEY – pomijam MalwareBazaar, ThreatFox i URLhaus');
    }
    await step('MalShare', () => malShare(out));

    const addedSha = await store.addSha(out.sha);
    if (out.urls.length || out.hosts.length) await store.setWeb(out.urls, out.hosts);
    let addedMd5 = 0;
    await step('VirusShare', async () => { addedMd5 = await virusShare(); });

    s.lastRun = new Date().toISOString();
    s.lastError = errors.length ? errors.join(' | ') : null;
    await store.save();
    log(`Aktualizacja: +${addedSha} SHA-256, +${addedMd5} MD5, WWW ${s.web.count}, błędy: ${errors.length}`);
    return { addedSha, addedMd5, errors };
  } finally { running = false; }
}

module.exports = { runUpdate, isRunning: () => running };
