# Dane syntetyczne na podstawie sesji `let_me_in_pls`

To są **dane syntetyczne**, a nie nagranie z laboratorium. Nadają się do uruchomienia i
strojenia treningu. Nie nadają się do raportowania wyników ani do zbioru testowego.

## Co jest w paczce

| Ścieżka | Co to jest |
|---|---|
| `data/raw/let_me_in_pls_counters.csv` | prawdziwe nagranie z 14.12 (38 min, 1135 kroków po 2 s) |
| `data/attacks/let_me_in_pls_attacks.csv` | odtworzony protokół ataków do tego nagrania (opis niżej) |
| `data/synthetic/raw/syn_000…023_counters.csv` | 24 sesje syntetyczne po 1 h (1800 kroków) |
| `data/synthetic/attacks/syn_…_attacks.csv` | etykiety do sesji syntetycznych |
| `data/synthetic/manifest.json` | skąd pochodzi każdy atak (okno źródłowe, skala, rozciągnięcie) |
| `tools/make_synthetic.py` | generator; z tym samym `--seed` daje dokładnie te same pliki |

Razem ok. 24 godziny danych: ok. 34 200 kroków ruchu normalnego, 48 ataków brute force
(7 800 kroków) i 42 skany (840 kroków).

## Odtworzony protokół ataków dla `let_me_in_pls`

Nie było `attack_log.py`, więc okna wyznaczyłem z logów. Linie odnoszą się do pliku CSV.

| Wiersze CSV | Etykieta | Uzasadnienie |
|---|---|---|
| 481–768 | `ignore` | WinBox przez MAC: stały szum UDP i lokalne logowanie admina. Przy wdrożeniu tak nie będzie |
| 803 | `scan` | szybki skan: 1007 SYN, `psd` 996 |
| 806–846 | `ignore` | niepewne: pojedyncze SYN i 2 połączenia na WinBox tuż po skanie |
| 858–1117 | `bruteforce` | hydra SSH na `admin` z 192.168.88.20, 1624 nieudane logowania |

Zostaje ok. 18 minut ruchu normalnego. Z niego powstaje całe tło sesji syntetycznych.

## Jak powstała sesja syntetyczna

1. **Tło:** losowe 20-krokowe (40 s) fragmenty prawdziwego ruchu normalnego sklejone w 1 h.
2. **Ataki:** 2–5 na sesję, pierwszy po co najmniej 10 minutach, odstępy 3–12 minut.
   - **Brute force:** losowy wycinek (30–100%) prawdziwego okna, nadwyżka ponad ruch
     normalny pomnożona ×0,25–4 i rozciągnięta w czasie ×0,3–1,5. Udaje wolniejszych i
     szybszych atakujących oraz krótsze ataki.
   - **Szybki skan:** prawdziwy skan ×0,1–1,5 (ok. 100–1500 portów), rozłożony na 1–3 kroki.
   - **Wolny skan:** prawdziwy skan ×0,1–1, rozłożony na 15–90 kroków (30 s – 3 min).
3. **Trudne przypadki:** 0–3 razy na sesję jedno pomylone hasło SSH (`ssh_new` 1,
   `ssh_fail` 1), opisane jako **ruch normalny**. Uczy to model, że pojedyncza pomyłka
   to nie atak.
4. **Szum:** ±1 tylko na `udp` i `conntrack`. Rzadkich cech (`psd`, `ssh_fail`,
   `winbox_new` itd.) generator nie rusza, żeby w ruchu normalnym nie pojawiły się
   fałszywe skany ani nieudane logowania.

## Ograniczenia, które trzeba znać

- **Brak floodów.** W nagraniu nie było żadnego, więc model nie nauczy się ich wykrywać.
- **Mało różnorodny ruch normalny.** 24 godziny powstały z 18 minut. Model zna tylko ten
  jeden fragment laboratorium, łącznie z ciągłym rozłączaniem ether2/ether3.
- **Wolne skany to założenie.** W nagraniu był tylko szybki skan. Dla wolnych przyjąłem,
  że reguła `psd` liczy dopiero od ok. 5 SYN na krok, bo `psd=21,3s,3,1` potrzebuje
  ok. 7 portów w 3 s. Sprawdźcie to w laboratorium na nagraniu z wolnym nmapem (`-T2`).
- **Brute force tylko na jedno konto i z jednego narzędzia.** Różne prędkości są
  przeskalowaniem tego samego ataku, a nie innym narzędziem.
- **Walidacja na tych danych jest optymistyczna.** Sesje syntetyczne są do siebie
  podobne, więc wynik na nich nie mówi, jak model poradzi sobie z nowym nagraniem.

## Jak użyć

Pobierzcie paczkę z dysku zespołu i rozpakujcie ją w katalogu głównym repozytorium.

Do treningu nie trzeba niczego kopiować. Sesje syntetyczne dołącza opcja (domyślnie
wyłączona):

```sh
.venv/bin/python -m snn_ids.features fit                       # skalowanie wejść
.venv/bin/python -m snn_ids.train --include-synthetic          # trening (dzieli sesje na trening/walidację)
```

Nie kopiujcie plików `syn_*` do `data/raw`: bez `--include-synthetic` trening je pomija.
Nigdy nie kopiujcie plików `syn_*` ani `let_me_in_pls` do `data/test`; `syn_*` w `data/test`
zatrzymuje trening i ewaluację błędem. Ocena modelu (`make real`, `evaluate`) wymaga
osobnej, prawdziwej sesji testowej nagranej na RB2011.

Gdy będą nowe nagrania z `attack_log.py`, wygenerujcie zbiór od nowa ze wszystkich:

```sh
python tools/make_synthetic.py --real-raw data/raw --real-attacks data/attacks \
    --out data/synthetic --sessions 24 --steps 1800 --seed 1
```

Generator pomija pliki `syn_*` na wejściu, więc nie zbuduje danych syntetycznych z danych
syntetycznych. Próg `psd` wolnych skanów i lista cech z szumem są w `config.yaml`
(`synthetic.psd_min_syn`, `augment.noise_features`).

## Uwaga dla repozytorium

Szum w `src/snn_ids/augment.py` jest już ograniczony do `augment.noise_features`
(`udp`, `conntrack`), tak jak w `tools/make_synthetic.py`.
