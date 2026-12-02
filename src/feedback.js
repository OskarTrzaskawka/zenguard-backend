// Opinie z aplikacji (ZenGuard, ZenCleaner) → kanał na Discordzie.
// Adres webhooka jest TYLKO w .env na serwerze (FEEDBACK_WEBHOOK) – aplikacje go nie znają,
// więc nie da się go wyciągnąć z pliku .exe/.apk i spamować kanału.
const crypto = require('node:crypto');
const cfg = require('./config');
const { log } = require('./util');

const salt = crypto.randomBytes(16);   // losowa sól tylko w pamięci – IP nie jest nigdzie zapisywane
const perIp = new Map();     // skrót IP → liczba opinii w tej godzinie
let globalCount = 0;
setInterval(() => { perIp.clear(); globalCount = 0; }, 3_600_000).unref();

const KINDS = {
  idea: { pl: 'Pomysł', color: 0x1f6feb, icon: '💡' },
  bug: { pl: 'Błąd', color: 0xd92d20, icon: '🐞' },
  praise: { pl: 'Pochwała', color: 0x0b8a5f, icon: '⭐' },
};
const APPS = { cleaner: 'ZenCleaner', guard: 'ZenGuard' };

const clean = (v, max) => String(v ?? '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').trim().slice(0, max);

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

/** Zwraca [kod HTTP, treść odpowiedzi]. */
async function handle(req, ip) {
  if (req.method !== 'POST') return [405, { error: 'POST only' }];
  if (!cfg.feedbackWebhook) return [503, { error: 'feedback not configured' }];

  const key = crypto.createHmac('sha256', salt).update(ip).digest('hex').slice(0, 16);
  const n = (perIp.get(key) || 0) + 1;
  perIp.set(key, n);
  if (n > cfg.feedbackPerHour) return [429, { error: 'too many' }];
  if (++globalCount > cfg.feedbackGlobalPerHour) return [429, { error: 'busy' }];

  let data;
  try { data = JSON.parse(await readBody(req, 8192)); } catch { return [400, { error: 'bad json' }]; }
  const text = clean(data.text, 1500);
  if (text.length < 5) return [400, { error: 'too short' }];
  const kind = KINDS[data.kind] ? data.kind : 'idea';
  const app = APPS[data.app] || 'App';
  const platform = data.platform === 'android' ? 'Android' : 'Windows';
  const version = clean(data.version, 20);
  const contact = clean(data.contact, 100);
  const meta = [clean(data.lang, 5).toUpperCase(), clean(data.os, 40)].filter(Boolean).join(' · ');

  const k = KINDS[kind];
  const body = {
    username: `${app} – opinie`,
    allowed_mentions: { parse: [] }, // żadnych @everyone / @here / pingów z treści użytkownika
    embeds: [{
      title: `${k.icon} ${k.pl} · ${app} ${platform} ${version}`.trim(),
      description: text,
      color: k.color,
      fields: [
        ...(contact ? [{ name: 'Kontakt', value: contact, inline: true }] : []),
        ...(meta ? [{ name: 'System', value: meta, inline: true }] : []),
      ],
      timestamp: new Date().toISOString(),
    }],
  };
  try {
    const r = await fetch(cfg.feedbackWebhook, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    if (!r.ok) { log('feedback: Discord odpowiedział', r.status); return [502, { error: 'discord error' }]; }
  } catch (e) {
    log('feedback: błąd wysyłki', e.message);
    return [502, { error: 'discord unreachable' }];
  }
  return [200, { ok: true }];
}

module.exports = { handle };
