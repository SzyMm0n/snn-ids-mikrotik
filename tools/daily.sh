#!/usr/bin/env bash
# Nocny przebieg: (opcjonalnie) pobierz nagrania, wytrenuj, porównaj modele, dopisz wynik.
#
# cron (00:30, po zamknięciu pliku z dnia):
#   30 0 * * * /sciezka/do/snn-ids-mikrotik/tools/daily.sh
#
# Jeśli logger działa na innej maszynie, ustaw w cronie, skąd kopiować (katalog data/ loggera,
# logowanie kluczem SSH):
#   30 0 * * * SNN_DATA_SRC=user@logger:/opt/snn/data /sciezka/do/.../tools/daily.sh
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p reports/daily
exec >>reports/daily/cron.log 2>&1
exec 9>reports/daily/.lock
flock -n 9 || { echo "$(date -Is) poprzedni przebieg jeszcze trwa"; exit 0; }
echo "=== $(date -Is)"
if [[ -n "${SNN_DATA_SRC:-}" ]]; then
    for d in raw attacks; do
        rsync -a --include='*.csv' --exclude='*' "$SNN_DATA_SRC/$d/" "data/$d/"
    done
fi
.venv/bin/python -m snn_ids.daily
