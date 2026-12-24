# Zbieranie danych w domu

Router stoi w domu w osobnej sieci (VLAN 88, `192.168.88.0/24`), a normalny ruch, zapis danych
i ataki działają na serwerze Legion (Proxmox). Instrukcja laboratorium jest w
[`README.md`](../README.md), opis modelu i potoku w [`PIPELINE.md`](../PIPELINE.md).

## Droga danych

```
router ──► kontener z loggerem ──► data/raw/<sesja>_counters.csv ──┐
Kali ────► protokół ataków ──────► data/attacks/<sesja>_attacks.csv┴─► kontener z potokiem
                                                                       tools/daily.sh (cron)
```

1. Jedna sesja to jeden dzień. Nazwa sesji w obu plikach musi być **taka sama**.
2. Protokół ataków ma kolumny `start_iso,end_iso,type,notes`, gdzie `type` to `scan`,
   `bruteforce`, `flood` albo `ignore`. Atak z dwóch podakcji to **dwa wiersze**.
3. Kali kopiuje protokół do kontenera z loggerem raz na dobę, po ostatnim ataku.
4. Potok działa w osobnym kontenerze, na procesorze, bez karty graficznej.

## Kontener z potokiem

Potrzebne: `git`, `make`, `rsync`, klient SSH i [`uv`](https://docs.astral.sh/uv/).

```sh
git clone -b home https://github.com/SzyMm0n/snn-ids-mikrotik && cd snn-ids-mikrotik
make venv && make test
```

Cron, po północy, gdy plik z dnia jest już zamknięty (klucz SSH tylko do odczytu danych):

```
30 0 * * * SNN_DATA_SRC=<użytkownik>@<logger>:<katalog data> <repo>/tools/daily.sh
```

Wynik rano: `reports/daily/latest.md`. Błędy: `reports/daily/cron.log`.

## Gdy router przestanie wysyłać dane

Po dziurze dłuższej niż 3 kroki pierwszy wiersz sam dostaje etykietę `ignore`. Jeśli w czasie
wysycenia zostały jakieś niepewne wiersze, dopisz do protokołu ataków wiersz typu `ignore`
z początkiem i końcem dziury. Zapisany początek floodu zostaje atakiem.
