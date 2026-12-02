# ZenGuard Backend

Serwer aktualizacji bazy wirusów dla **ZenGuard**. Co określony czas (domyślnie co 60 minut) pobiera darmowe bazy,
zapisuje je u siebie i udostępnia aplikacjom ZenGuard. Aplikacje pobierają wszystko **tylko z tego serwera**:

- klucz abuse.ch zostaje na serwerze i **nigdy nie trafia do programu** na komputerach użytkowników,
- aplikacja pobiera pełną bazę tylko raz, a potem wyłącznie **paczki różnic** (kilka kB – kilka MB),
- jeśli źródło zmieni adres lub format, poprawiasz tylko serwer.

Autor: [Oskar Trzaskawka](https://github.com/OskarTrzaskawka) · Pomoc: [Discord](https://discord.gg/U5fzuzbgkF)

## Szybka instalacja na VPS (update.themurphybot.com)

1. W DNS domeny dodaj rekord **A**: `update` → IP Twojego VPS (w Cloudflare może być pomarańczowa chmurka).
2. Na VPS wpisz:

```bash
sudo su
ABUSECH_KEY=TWOJ_KLUCZ_ABUSE_CH bash <(curl -fsSL https://raw.githubusercontent.com/OskarTrzaskawka/zenguard-backend/main/install.sh)
```

Skrypt: instaluje Dockera, pobiera kod do `/opt/zenguard-backend`, tworzy `.env`, uruchamia kontener na porcie **7777**
(dostępnym tylko lokalnie) i ustawia HTTPS dla `update.themurphybot.com` (nginx + certbot, a gdy nie ma nginx – Caddy).

Sprawdzenie: `curl https://update.themurphybot.com/health`

Aktualizacja serwera do nowej wersji z GitHuba: uruchom tę samą komendę jeszcze raz (zrobi `git pull` i przebuduje kontener).
## Źródła

| Źródło | Co daje | Klucz |
|---|---|---|
| MalwareBazaar (abuse.ch) | SHA-256 próbek malware, pełna historia + nowości | `ABUSECH_KEY` |
| ThreatFox (abuse.ch) | SHA-256 + złośliwe domeny i adresy | `ABUSECH_KEY` |
| URLhaus (abuse.ch) | adresy rozsyłające malware (ochrona WWW) | `ABUSECH_KEY` |
| MalShare | dzienne listy SHA-256 | – (opcjonalnie `MALSHARE_KEY`) |
| AlienVault OTX | SHA-256, MD5, domeny, adresy | `OTX_KEY` (opcjonalnie) |
| Hybrid Analysis | SHA-256 groźnych próbek z sandboxa | `HYBRID_ANALYSIS_KEY` (opcjonalnie) |
| CERT Polska | polskie domeny phishingowe (hole.cert.pl) | – |
| Phishing Army, OpenPhish, Blocklist Project | domeny i adresy phishingowe / ransomware | – |
| Feodo Tracker, Emerging Threats | adresy IP botnetów | – |
| VirusShare | listy MD5 (65 536 hashy na listę) | – |

Przy pierwszym uruchomieniu serwer pobiera ok. 1,2 mln SHA-256, ~85 tys. złośliwych adresów WWW
i `VIRUSSHARE_LISTS` list MD5 (domyślnie 128 ≈ 8,4 mln). Pierwsza runda trwa kilka–kilkanaście minut, kolejne kilkadziesiąt sekund.

## API

| Adres | Opis |
|---|---|
| `GET /health` | stan serwera, czas ostatniej aktualizacji, ostatni błąd |
| `GET /v1/manifest` | numery paczek i nazwy plików (pobiera aplikacja) |
| `GET /v1/files/<plik>` | paczki `.txt.gz` (niezmienne, można je cache'ować) |
| `GET /v1/stats` | publiczne statystyki dla strony (CORS): aktywne urządzenia (dziś / 30 dni), pobrania, wykryte zagrożenia, wielkość baz |
| `GET /dl/windows`, `GET /dl/android` | licznik pobrań ze strony + przekierowanie do pliku (`DOWNLOAD_BASE`) |
| `GET /dl/cleaner`, `GET /dl/cleaner-android` | licznik pobrań ZenCleaner (Windows / Android) + przekierowanie do pliku |
| `GET /v1/cleaner/ping` | ZenCleaner uruchomiony (raz dziennie, do liczby aktywnych użytkowników – tylko skrót HMAC adresu) |
| `GET /v1/cleaner/freed?b=N` | ZenCleaner zwolnił N bajtów (limit 10 zgłoszeń i 500 GB na urządzenie na godzinę) |
| `GET /v1/threat?p=windows\|android&n=1` | anonimowy sygnał z aplikacji „wykryto N zagrożeń” (bez nazw plików i skrótów, limit na urządzenie) |

Statystyki nie przechowują adresów IP – tylko skrót HMAC-SHA256 z tajną solą, usuwany po 30 dniach.

Format plików: SHA-256 `hash;nazwa`, MD5 `hash`, WWW `u adres` / `h domena`, po jednym w linii (gzip).

### Dwie osobne bazy: komputer i telefon

| Klucz w manifeście | Dla kogo | Zawartość |
|---|---|---|
| `sha256` + `md5` | ZenGuard na Windows | próbki na komputer (EXE, DLL, skrypty…) + listy MD5 |
| `android` | ZenGuard na Androida | tylko próbki APK/DEX (typ pliku z MalwareBazaar, rodziny `apk.*` z ThreatFox, analizy Android z Hybrid Analysis) |

Dzięki temu telefon pobiera małą bazę (zamiast ~190 MB), a komputer nie dostaje próbek, których i tak nie uruchomi.
Po aktualizacji serwera do tej wersji pierwsza runda jednorazowo pobiera ponownie pełne eksporty MalwareBazaar i ThreatFox,
żeby zbudować bazę Android z całej historii.

---

## Instalacja na VPS (Docker) – zalecana

Wymagania: VPS z Linuxem (Ubuntu/Debian), 1 GB RAM, ~2 GB miejsca na dysku.

```bash
# 1. Docker (jeśli jeszcze nie ma)
curl -fsSL https://get.docker.com | sh

# 2. Pobierz kod
git clone https://github.com/OskarTrzaskawka/zenguard-backend.git
cd zenguard-backend

# 3. Konfiguracja
cp .env.example .env
nano .env            # wpisz ABUSECH_KEY

# 4. Start (zbuduje obraz i uruchomi w tle, z automatycznym restartem)
docker compose up -d --build

# 5. Sprawdź
docker compose logs -f           # Ctrl+C, żeby wyjść z podglądu
curl http://localhost:7777/health
```

Aktualizacja serwera po zmianach w repozytorium:

```bash
cd zenguard-backend
git pull
docker compose up -d --build
```

Dane (bazy i paczki) są w wolumenie `zenguard-data`, więc przetrwają aktualizację i restart.

### HTTPS (zalecane)

Najprościej przez [Caddy](https://caddyserver.com/) – sam załatwia certyfikat Let's Encrypt.
Ustaw rekord DNS, np. `updates.twojadomena.pl` → IP VPS, i:

```bash
sudo apt install -y caddy
echo 'updates.twojadomena.pl {
    reverse_proxy localhost:7777
}' | sudo tee /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Wtedy adres serwera dla aplikacji to `https://updates.twojadomena.pl`.

---

## Instalacja w Pterodactylu

1. W panelu admina utwórz serwer z jajkiem **Node.js (generic)** (np. z [parkervcp/eggs](https://github.com/parkervcp/eggs)), obraz Node 20 lub nowszy.
2. W zakładce **Startup** ustaw:
   - `GIT_ADDRESS` = `https://github.com/OskarTrzaskawka/zenguard-backend.git`
   - (dla prywatnego repo: `USERNAME` i `ACCESS_TOKEN` z GitHuba)
   - `AUTO_UPDATE` = `1` (przy każdym restarcie `git pull`)
   - `MAIN_FILE` / komenda startowa = `src/server.js`
   - `USER_UPLOAD` = `0`
3. Dodaj zmienne środowiskowe (Startup → Variables albo plik `.env` przez File Manager – serwer czyta zmienne systemowe):
   `ABUSECH_KEY`, `UPDATE_INTERVAL_MINUTES=60`, `VIRUSSHARE_LISTS=128`.
   Port ustawia się sam (`SERVER_PORT` z alokacji Pterodactyla).
4. Pamięć: co najmniej **1024 MB**, dysk **2048 MB**.
5. Uruchom serwer. W konsoli zobaczysz postęp pierwszej aktualizacji.

Adres dla aplikacji: `http://IP_WĘZŁA:PORT_ALOKACJI` (lub domena z reverse proxy i HTTPS).

> Jeśli jajko nie czyta pliku `.env`, wpisz zmienne bezpośrednio w Startup. Bez `ABUSECH_KEY` serwer działa,
> ale pobiera tylko MalShare i VirusShare.

---

## Podłączenie aplikacji ZenGuard

Zbuduj instalator z adresem serwera i **bez klucza** (klucz jest już tylko na serwerze):

```powershell
.\build.ps1 -SignatureServer "https://updates.twojadomena.pl"
```

Aplikacja przy każdej aktualizacji pobiera `/v1/manifest` i tylko brakujące paczki. Każda instalacja ma własną,
losową porę aktualizacji, więc zapytania rozkładają się równomiernie na całą dobę.

## Uruchomienie bez Dockera (np. do testów)

```bash
npm install
ABUSECH_KEY=... node src/server.js          # serwer + aktualizacje co 60 min
ABUSECH_KEY=... node src/server.js --once   # jedna aktualizacja i koniec
```

## Zmienne środowiskowe

| Zmienna | Domyślnie | Opis |
|---|---|---|
| `ABUSECH_KEY` | – | klucz z auth.abuse.ch |
| `UPDATE_INTERVAL_MINUTES` | 60 | co ile minut aktualizować (min. 10) |
| `VIRUSSHARE_LISTS` | 128 | ile najnowszych list MD5 trzymać |
| `MALSHARE_DAYS` | 30 | ile dni MalShare pobrać na start |
| `KEEP_DELTAS` | 200 | ile ostatnich paczek różnic w manifeście |
| `PORT` / `SERVER_PORT` | 7777 | port HTTP |
| `DATA_DIR` | `./data` (`/data` w Dockerze) | gdzie trzymać dane |
| `RATE_LIMIT_PER_MINUTE` | 120 | limit zapytań na IP |
| `ACCESS_TOKEN` | – | opcjonalny token (nagłówek `X-ZenGuard-Token`) |
