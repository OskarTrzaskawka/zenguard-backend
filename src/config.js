// Konfiguracja przez zmienne środowiskowe (plik .env w Dockerze albo "Startup variables" w Pterodactylu).
const path = require('node:path');

const int = (v, d) => (v !== undefined && v !== '' && !isNaN(+v) ? +v : d);
const bool = (v, d) => (v === undefined || v === '' ? d : /^(1|true|yes|tak|on)$/i.test(v));
const str = (v) => (v || '').trim();

module.exports = {
  // Pterodactyl podaje port w SERVER_PORT, Docker w PORT.
  port: int(process.env.SERVER_PORT ?? process.env.PORT, 7777),
  host: process.env.HOST || '0.0.0.0',
  dataDir: path.resolve(process.env.DATA_DIR || path.join(__dirname, '..', 'data')),
  publicUrl: str(process.env.PUBLIC_URL),

  // ---- Klucze API (zostają TYLKO na serwerze, nigdy nie trafiają do aplikacji) ----
  abuseKey: str(process.env.ABUSECH_KEY),            // MalwareBazaar + ThreatFox + URLhaus
  otxKey: str(process.env.OTX_KEY),                  // AlienVault OTX (opcjonalnie)
  hybridKey: str(process.env.HYBRID_ANALYSIS_KEY),   // Hybrid Analysis (opcjonalnie)
  malShareKey: str(process.env.MALSHARE_KEY),        // MalShare API (opcjonalnie)

  // ---- Harmonogram ----
  intervalMinutes: Math.max(10, int(process.env.UPDATE_INTERVAL_MINUTES, 60)),

  // ---- Bazy plików ----
  virusShareLists: Math.max(0, int(process.env.VIRUSSHARE_LISTS, 128)),
  malShareDays: Math.max(0, int(process.env.MALSHARE_DAYS, 30)),
  otxDays: Math.max(1, int(process.env.OTX_DAYS, 30)),

  // ---- Ochrona WWW ----
  webCertPl: bool(process.env.WEB_CERT_PL, true),
  webPhishingArmy: bool(process.env.WEB_PHISHING_ARMY, true),
  webOpenPhish: bool(process.env.WEB_OPENPHISH, true),
  webBlocklistProject: bool(process.env.WEB_BLOCKLIST_PROJECT, true),
  webBotnetIps: bool(process.env.WEB_BOTNET_IPS, true),
  // lista "malware" z Blocklist Project ma ~2,6 mln domen i więcej fałszywych alarmów – domyślnie wyłączona
  webBigMalwareList: bool(process.env.WEB_BIG_MALWARE_LIST, false),

  // ---- Paczki dla klientów ----
  keepDeltas: Math.max(10, int(process.env.KEEP_DELTAS, 200)),

  // ---- Ochrona serwera ----
  accessToken: str(process.env.ACCESS_TOKEN),
  // Aplikacja przy aktualizacji wysyła 1 zapytanie o manifest + kilka o paczki, więc 30/min to duży zapas.
  rateLimit: Math.max(5, int(process.env.RATE_LIMIT_PER_MINUTE, 30)),
  // Limit pełnych zrzutów (duże pliki) na IP na godzinę – chroni łącze VPS przed nadużyciem.
  fullDownloadsPerHour: Math.max(1, int(process.env.FULL_DOWNLOADS_PER_HOUR, 6)),

  // Skąd strona pobiera instalatory (przekierowanie z /dl/windows i /dl/android po zliczeniu pobrania)
  downloadBase: str(process.env.DOWNLOAD_BASE) || 'https://oskartrzaskawka.github.io/zenguard/download/',

  // ---- Opinie z aplikacji → Discord (adres webhooka zostaje TYLKO tutaj, w .env) ----
  feedbackWebhook: str(process.env.FEEDBACK_WEBHOOK),
  feedbackPerHour: Math.max(1, int(process.env.FEEDBACK_PER_HOUR, 4)),            // na jedno IP
  feedbackGlobalPerHour: Math.max(5, int(process.env.FEEDBACK_GLOBAL_PER_HOUR, 120)),

  userAgent: 'ZenGuard-Backend/1.0 (+https://github.com/OskarTrzaskawka)',
};
