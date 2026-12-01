// Konfiguracja przez zmienne środowiskowe (plik .env w Dockerze albo "Startup variables" w Pterodactylu).
const path = require('node:path');

const int = (v, d) => (v !== undefined && v !== '' && !isNaN(+v) ? +v : d);

module.exports = {
  // Pterodactyl podaje port w SERVER_PORT, Docker zwykle w PORT.
  port: int(process.env.SERVER_PORT ?? process.env.PORT, 8080),
  host: process.env.HOST || '0.0.0.0',
  dataDir: path.resolve(process.env.DATA_DIR || path.join(__dirname, '..', 'data')),

  // Klucz abuse.ch – NIGDY nie trafia do aplikacji klienckiej, zostaje tylko na serwerze.
  abuseKey: (process.env.ABUSECH_KEY || '').trim(),

  // Co ile minut sprawdzać źródła (abuse.ch generuje "recent" co 5 min, pełne zrzuty co godzinę).
  intervalMinutes: Math.max(10, int(process.env.UPDATE_INTERVAL_MINUTES, 60)),

  // Ile najnowszych list VirusShare (MD5, 65 536 hashy każda) trzymać.
  virusShareLists: Math.max(0, int(process.env.VIRUSSHARE_LISTS, 128)),
  // Ile dni wstecz pobrać z MalShare przy pierwszym uruchomieniu.
  malShareDays: Math.max(0, int(process.env.MALSHARE_DAYS, 30)),

  // Ile ostatnich paczek różnic pokazywać w manifeście (starsze klienty pobiorą pełny zrzut).
  keepDeltas: Math.max(10, int(process.env.KEEP_DELTAS, 200)),

  // Opcjonalny token: jeśli ustawiony, klient musi wysłać nagłówek X-ZenGuard-Token.
  accessToken: (process.env.ACCESS_TOKEN || '').trim(),

  // Limit zapytań na IP na minutę (ochrona przed nadużyciem).
  rateLimit: Math.max(10, int(process.env.RATE_LIMIT_PER_MINUTE, 120)),

  userAgent: 'ZenGuard-Backend/1.0 (+https://github.com/OskarTrzaskawka)',
};
