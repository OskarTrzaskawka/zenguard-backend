const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const zlib = require('node:zlib');
const readline = require('node:readline');
const { Readable } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const yauzl = require('yauzl');
const cfg = require('./config');

const log = (...a) => console.log(new Date().toISOString(), ...a);

/** Pobiera plik na dysk (strumieniowo). Klucz w URL nigdy nie trafia do logów. */
async function download(url, dest, label) {
  const res = await fetch(url, { headers: { 'User-Agent': cfg.userAgent } });
  if (!res.ok) throw new Error(`${label}: HTTP ${res.status}`);
  await pipeline(Readable.fromWeb(res.body), fs.createWriteStream(dest));
  return dest;
}

async function fetchText(url, label) {
  const res = await fetch(url, { headers: { 'User-Agent': cfg.userAgent } });
  if (!res.ok) throw new Error(`${label}: HTTP ${res.status}`);
  return res.text();
}

async function head(url) {
  try {
    const res = await fetch(url, { method: 'HEAD', headers: { 'User-Agent': cfg.userAgent } });
    return res.ok;
  } catch { return false; }
}

/** Zwraca strumień tekstu z pliku – rozpakowuje ZIP (pierwszy plik) lub GZIP, jeśli trzeba. */
async function openText(file) {
  const fd = await fsp.open(file, 'r');
  const sig = Buffer.alloc(2);
  await fd.read(sig, 0, 2, 0);
  await fd.close();
  if (sig[0] === 0x50 && sig[1] === 0x4b) {
    return new Promise((resolve, reject) => {
      yauzl.open(file, { lazyEntries: true }, (err, zip) => {
        if (err) return reject(err);
        zip.readEntry();
        zip.on('entry', (entry) => {
          if (/\/$/.test(entry.fileName) || entry.uncompressedSize === 0) return zip.readEntry();
          zip.openReadStream(entry, (e, s) => (e ? reject(e) : resolve(s)));
        });
        zip.on('error', reject);
      });
    });
  }
  const s = fs.createReadStream(file);
  return sig[0] === 0x1f && sig[1] === 0x8b ? s.pipe(zlib.createGunzip()) : s;
}

async function* lines(stream) {
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });
  for await (const l of rl) yield l;
}

/** Dzieli wiersz CSV z uwzględnieniem cudzysłowów. */
function splitCsv(line) {
  const out = []; let cur = ''; let q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === '"') { if (q && line[i + 1] === '"') { cur += '"'; i++; } else q = !q; }
    else if (!q && (c === ',' || c === ';' || c === '\t')) { out.push(cur.trim()); cur = ''; }
    else cur += c;
  }
  out.push(cur.trim());
  return out;
}

const isSha256 = (s) => /^[0-9a-fA-F]{64}$/.test(s);
const isMd5 = (s) => /^[0-9a-fA-F]{32}$/.test(s);

/** Zapisuje linie do pliku .gz (atomowo przez plik tymczasowy). */
async function writeGz(file, linesArr) {
  const tmp = file + '.tmp';
  const gz = zlib.createGzip({ level: 9 });
  const out = fs.createWriteStream(tmp);
  const done = pipeline(gz, out);
  for (const l of linesArr) { if (!gz.write(l + '\n')) await new Promise((r) => gz.once('drain', r)); }
  gz.end();
  await done;
  await fsp.rename(tmp, file);
}

/** Skleja pliki .gz w jeden (wielosegmentowy GZIP jest poprawnym plikiem GZIP). */
async function concatFiles(files, dest) {
  const tmp = dest + '.tmp';
  const out = fs.createWriteStream(tmp);
  for (const f of files) {
    await new Promise((resolve, reject) => {
      const r = fs.createReadStream(f);
      r.on('error', reject); r.on('end', resolve);
      r.pipe(out, { end: false });
    });
  }
  await new Promise((r) => out.end(r));
  await fsp.rename(tmp, dest);
}

module.exports = { log, download, fetchText, head, openText, lines, splitCsv, isSha256, isMd5, writeGz, concatFiles };
