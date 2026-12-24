# Ataki z Kali

Skryptu ataków tu nie ma: repozytorium jest publiczne i zgodnie z [`CLAUDE.md`](../../CLAUDE.md)
nie zawiera kodu ataków. Skrypt leży tylko na maszynie Kali. Tu jest to, co musi wiedzieć potok.

- Jedyny cel: router `192.168.88.1`, za zgodą właściciela.
- 2–4 ataki na dobę o losowych godzinach, co najmniej 60 minut przerwy, ostatni start do 22:59.
- Jeden atak to dwie podakcje różnych typów (`scan`, `bruteforce`, `flood`), 10–30 s przerwy.
- Protokół na Kali: `~/MikroTikLab/data/attacks/YYYY-MM-DD_dom_attacks.csv`. Nazwa sesji `YYYY-MM-DD_dom` jest taka sama jak w loggerze.

```
start_iso,end_iso,type,notes
2026-01-01T10:00:00+01:00,2026-01-01T10:00:30+01:00,flood,"przykład, nie prawdziwy wpis"
```

Każda podakcja ma osobny wiersz. Atak spóźniony o ponad 10 minut nie jest wykonywany,
a w protokole zostaje wiersz `ignore`.

Skrypt ataków zapisuje protokół tylko na Kali. Do kontenera `snn-logger` przenosi go co noc
`snn-attacks-pull` ([`home/README.md`](../README.md), krok 6). Bez protokołu potok pominie ten dzień.
