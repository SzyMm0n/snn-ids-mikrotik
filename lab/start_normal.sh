#!/usr/bin/env bash
# Normalny ruch w labie SNN-IDS - uruchamianie na Linux / macOS (bash 3.2+).
#
#   lab/start_normal.sh user
#   lab/start_normal.sh fileserver
#   lab/start_normal.sh kali
#   lab/start_normal.sh user --dry-run        # tylko plan, nic nie wysyla
#
# Role: fileserver (PC1), user (PC2), kali (PC3 w fazie "normalnej").
# Wymaga python3 (Linux: zwykle jest; macOS: xcode-select --install lub python.org).
# Zatrzymanie: Ctrl-C. Log czynnosci: lab/logs/normal_<rola>_<host>_<czas>.csv
# Opis czynnosci i sciezek: lab/NORMAL_TRAFFIC.md
set -euo pipefail

# ---- USTAWIENIA LABU (edytuj) -------------------------------------------------
ROUTER="192.168.88.1"                  # brama = MikroTik
FILESERVER="http://192.168.88.20:8080" # PC1 (lab/normal_traffic.py serve)
SSH_KEY=""        # np. "$HOME/.ssh/snn_admin" (klucz dodany na routerze; puste = bez SSH)
SSH_BAD_KEY=""    # np. "$HOME/.ssh/snn_bad"   (klucz NIE dodany; puste = bez odrzuconych logowan)
# -------------------------------------------------------------------------------

ROLE="${1:-}"
DRY="${2:-}"
case "$ROLE" in
  fileserver|user|kali) ;;
  *) echo "uzycie: $0 fileserver|user|kali [--dry-run]" >&2; exit 2 ;;
esac

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$HERE/normal_traffic.py"
PY="$(command -v python3 || command -v python || true)"
if [ -z "$PY" ]; then
  echo "Nie znaleziono python3 (Debian/Kali: sudo apt install python3; macOS: xcode-select --install)" >&2
  exit 1
fi
if { [ -n "$SSH_KEY" ] || [ -n "$SSH_BAD_KEY" ]; } && ! command -v ssh >/dev/null; then
  echo "Brak klienta ssh (Debian/Kali: sudo apt install openssh-client)" >&2
  exit 1
fi

mkdir -p "$HERE/logs"
LOG="$HERE/logs/normal_${ROLE}_$(hostname -s)_$(date +%Y%m%d_%H%M%S).csv"

ARGS=(run --profile "$ROLE" --router "$ROUTER" --log "$LOG" -v)
if [ "$ROLE" != "fileserver" ]; then ARGS+=(--fileserver "$FILESERVER"); fi
if [ -n "$SSH_KEY" ]; then ARGS+=(--ssh-key "$SSH_KEY"); fi
if [ -n "$SSH_BAD_KEY" ]; then ARGS+=(--ssh-bad-key "$SSH_BAD_KEY"); fi
if [ "$DRY" = "--dry-run" ]; then ARGS+=(--dry-run); fi

if [ "$ROLE" = "fileserver" ] && [ "$DRY" != "--dry-run" ]; then
  # serwer plikow na :8080 w tle (zapora: sudo ufw allow 8080/tcp)
  "$PY" "$SCRIPT" serve --dir "$HERE/files" &
  SERVER_PID=$!
  trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT
  echo "serwer plikow uruchomiony (PID $SERVER_PID)"
fi

"$PY" "$SCRIPT" "${ARGS[@]}"
