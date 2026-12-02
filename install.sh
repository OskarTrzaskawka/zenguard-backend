#!/usr/bin/env bash
# ZenGuard backend – instalacja / aktualizacja na VPS (Ubuntu / Debian). Uruchom jako root.
#
#   ABUSECH_KEY=twoj_klucz bash install.sh
#
# Zmienne (opcjonalne): DOMAIN, PORT, DIR, REPO, OTX_KEY, HYBRID_ANALYSIS_KEY, MALSHARE_KEY, FEEDBACK_WEBHOOK
set -euo pipefail

REPO="${REPO:-https://github.com/OskarTrzaskawka/zenguard-backend.git}"
DIR="${DIR:-/opt/zenguard-backend}"
DOMAIN="${DOMAIN:-update.themurphybot.com}"
PORT="${PORT:-7777}"

say() { printf '\n\033[1;32m==> %s\033[0m\n' "$*"; }
warn() { printf '\n\033[1;33m!!  %s\033[0m\n' "$*"; }

[ "$(id -u)" -eq 0 ] || { echo "Uruchom jako root: sudo su"; exit 1; }

say "Pakiety systemowe"
apt-get update -y
apt-get install -y git curl ca-certificates

if ! command -v docker >/dev/null 2>&1; then
  say "Instalacja Dockera"
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker

say "Kod serwera w $DIR"
if [ -d "$DIR/.git" ]; then git -C "$DIR" pull --ff-only; else git clone "$REPO" "$DIR"; fi
cd "$DIR"

say "Konfiguracja (.env)"
[ -f .env ] || cp .env.example .env
setenv() { # setenv NAZWA wartość – ustawia tylko, jeśli podano wartość
  [ -n "${2:-}" ] || return 0
  if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi
}
setenv ABUSECH_KEY "${ABUSECH_KEY:-}"
setenv OTX_KEY "${OTX_KEY:-}"
setenv FEEDBACK_WEBHOOK "${FEEDBACK_WEBHOOK:-}"
setenv HYBRID_ANALYSIS_KEY "${HYBRID_ANALYSIS_KEY:-}"
setenv MALSHARE_KEY "${MALSHARE_KEY:-}"
setenv PORT "$PORT"
setenv PUBLIC_PORT "$PORT"
setenv PUBLIC_URL "https://$DOMAIN"
chmod 600 .env
grep -q '^ABUSECH_KEY=.\+' .env || warn "Brak ABUSECH_KEY w $DIR/.env – abuse.ch będzie pominięte"

say "Budowanie i start kontenera"
docker compose up -d --build

say "Reverse proxy i HTTPS dla $DOMAIN"
if systemctl is-active --quiet nginx; then
  cat > "/etc/nginx/sites-available/$DOMAIN" <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    location / {
        proxy_pass http://127.0.0.1:$PORT;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 300s;
        proxy_buffering off;
    }
}
EOF
  ln -sf "/etc/nginx/sites-available/$DOMAIN" "/etc/nginx/sites-enabled/$DOMAIN"
  nginx -t && systemctl reload nginx
  apt-get install -y certbot python3-certbot-nginx
  certbot --nginx -d "$DOMAIN" --non-interactive --agree-tos --register-unsafely-without-email --redirect \
    || warn "certbot nie wydał certyfikatu – sprawdź, czy rekord DNS $DOMAIN wskazuje na ten serwer"
elif ! ss -ltn | grep -qE ':(80|443)\s'; then
  if ! command -v caddy >/dev/null 2>&1; then
    apt-get install -y debian-keyring debian-archive-keyring apt-transport-https gnupg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --batch --yes --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -y && apt-get install -y caddy
  fi
  if ! grep -q "$DOMAIN" /etc/caddy/Caddyfile 2>/dev/null; then
    printf '\n%s {\n    reverse_proxy 127.0.0.1:%s\n}\n' "$DOMAIN" "$PORT" >> /etc/caddy/Caddyfile
  fi
  systemctl enable --now caddy
  systemctl reload caddy
else
  warn "Porty 80/443 zajmuje inny program (nie nginx). Ustaw w nim przekierowanie $DOMAIN -> http://127.0.0.1:$PORT"
fi

say "Sprawdzenie"
sleep 3
curl -fsS "http://127.0.0.1:$PORT/health" && echo
echo
echo "Gotowe. Pierwsza aktualizacja bazy trwa kilka-kilkanaście minut. Podgląd:"
echo "  cd $DIR && docker compose logs -f"
echo "Adres dla aplikacji ZenGuard: https://$DOMAIN"
