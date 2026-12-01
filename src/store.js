// Magazyn danych serwera: stan (state.json), znane hashe i pliki paczek w data/files.
//
// SHA-256: każda aktualizacja z nowymi hashami tworzy paczkę "sha256-delta-<seq>.txt.gz".
//          Pełny zrzut = sklejone wszystkie paczki (gzip wielosegmentowy).
// Android: osobna baza dla telefonów (APK/DEX) – "android-delta-<seq>.txt.gz", format jak SHA-256.
// MD5:     każda lista VirusShare to jedna paczka "md5-delta-<seq>.txt.gz".
// WWW:     pełna lista złośliwych adresów/domen odświeżana przy każdej aktualizacji.
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const cfg = require('./config');
const { openText, lines, writeGz, concatFiles, log } = require('./util');

const filesDir = path.join(cfg.dataDir, 'files');
const statePath = path.join(cfg.dataDir, 'state.json');

const state = {
  sha: { seq: 0, count: 0, full: null },
  md5: { seq: 0, count: 0, full: null },
  android: { seq: 0, count: 0, full: null },
  bazaarAndroidDone: false,
  threatFoxAndroidDone: false,
  web: { seq: 0, count: 0, file: null },
  virusShare: { latest: 511, done: [] },
  malShareDays: [],
  otxSince: null,
  bazaarFullDone: false,
  threatFoxFullDone: false,
  lastRun: null,
  lastError: null,
};

// Zbiór znanych SHA-256 (64-bitowy prefiks jako BigInt → mało pamięci, kolizje praktycznie niemożliwe).
const knownSha = new Set();
const knownAndroid = new Set();
let md5Dirty = false;
const key = (hex) => BigInt('0x' + hex.slice(0, 16));

async function init() {
  await fsp.mkdir(filesDir, { recursive: true });
  try { Object.assign(state, JSON.parse(await fsp.readFile(statePath, 'utf8'))); } catch { /* pierwszy start */ }
  // odbuduj zbiór znanych SHA z paczek na dysku
  for (const f of await deltaFiles('sha256')) {
    for await (const l of lines(await openText(f))) {
      const h = l.slice(0, 64);
      if (h.length === 64) knownSha.add(key(h));
    }
  }
  for (const f of await deltaFiles('android')) {
    for await (const l of lines(await openText(f))) {
      const h = l.slice(0, 64);
      if (h.length === 64) knownAndroid.add(key(h));
    }
  }
  if (!state.android) state.android = { seq: 0, count: 0, full: null };
  log(`store: ${knownSha.size} znanych SHA-256 (PC), ${knownAndroid.size} Android, md5 seq ${state.md5.seq}`);
}

async function save() {
  const tmp = statePath + '.tmp';
  await fsp.writeFile(tmp, JSON.stringify(state, null, 2));
  await fsp.rename(tmp, statePath);
}

async function deltaFiles(kind) {
  let names = [];
  try { names = await fsp.readdir(filesDir); } catch { return []; }
  return names
    .map((n) => ({ n, m: n.match(new RegExp(`^${kind}-delta-(\\d+)\\.txt\\.gz$`)) }))
    .filter((x) => x.m)
    .sort((a, b) => +a.m[1] - +b.m[1])
    .map((x) => path.join(filesDir, x.n));
}

/** Dodaje nowe SHA-256 do wybranej bazy (pomija znane). Zwraca liczbę dodanych. */
async function addHashes(kind, s, known, entries /* Array<[hex, name]> */) {
  const fresh = [];
  for (const [hex, name] of entries) {
    const h = hex.toLowerCase();
    const k = key(h);
    if (known.has(k)) continue;
    known.add(k);
    fresh.push(name && name !== 'n/a' ? `${h};${name.replace(/[\r\n;]/g, ' ')}` : h);
  }
  if (fresh.length === 0) return 0;
  s.seq++;
  s.count += fresh.length;
  await writeGz(path.join(filesDir, `${kind}-delta-${s.seq}.txt.gz`), fresh);
  await rebuildFull(kind, s);
  return fresh.length;
}

/** Baza na komputer (Windows). */
const addSha = (entries) => addHashes('sha256', state.sha, knownSha, entries);
/** Baza na telefon (Android: APK/DEX). */
const addAndroid = (entries) => addHashes('android', state.android, knownAndroid, entries);

/** Dodaje jedną listę MD5 (VirusShare) jako paczkę. */
async function addMd5List(hashes) {
  if (hashes.length === 0) return 0;
  state.md5.seq++;
  state.md5.count += hashes.length;
  md5Dirty = true;
  await writeGz(path.join(filesDir, `md5-delta-${state.md5.seq}.txt.gz`), hashes);
  return hashes.length;
}

async function finishMd5() {
  if (!md5Dirty && state.md5.full) return;
  await rebuildFull('md5', state.md5);
  md5Dirty = false;
}

async function rebuildFull(kind, s) {
  const deltas = await deltaFiles(kind);
  if (deltas.length === 0) return;
  const name = `${kind}-full-${s.seq}.txt.gz`;
  await concatFiles(deltas, path.join(filesDir, name));
  // usuń stare pełne zrzuty
  for (const n of await fsp.readdir(filesDir)) {
    if (n.startsWith(`${kind}-full-`) && n !== name) await fsp.rm(path.join(filesDir, n), { force: true });
  }
  s.full = `v1/files/${name}`;
}

async function setWeb(urls, hosts) {
  const linesArr = [...new Set(urls)].map((u) => 'u ' + u).concat([...new Set(hosts)].map((h) => 'h ' + h));
  if (linesArr.length === 0) return;
  state.web.seq++;
  const name = `web-${state.web.seq}.txt.gz`;
  await writeGz(path.join(filesDir, name), linesArr);
  for (const n of await fsp.readdir(filesDir)) {
    if (n.startsWith('web-') && n !== name) await fsp.rm(path.join(filesDir, n), { force: true });
  }
  state.web.file = `v1/files/${name}`;
  state.web.count = linesArr.length;
}

async function manifest() {
  const pack = async (kind, s) => {
    const all = await deltaFiles(kind);
    const deltas = all.slice(-cfg.keepDeltas).map((f) => ({
      seq: +path.basename(f).match(/-(\d+)\.txt\.gz$/)[1],
      file: `v1/files/${path.basename(f)}`,
    }));
    return { seq: s.seq, count: s.count, full: s.full, deltas };
  };
  return {
    version: 1,
    generated: state.lastRun,
    sha256: await pack('sha256', state.sha),
    md5: await pack('md5', state.md5),
    // osobna, mała baza dla aplikacji na Androida
    android: await pack('android', state.android),
    web: { seq: state.web.seq, count: state.web.count, file: state.web.file },
  };
}

function filePath(name) {
  if (!/^[a-z0-9.-]+$/i.test(name)) return null; // brak "../" itp.
  const p = path.join(filesDir, name);
  return fs.existsSync(p) ? p : null;
}

module.exports = { state, init, save, addSha, addAndroid, addMd5List, finishMd5, setWeb, manifest, filePath };
