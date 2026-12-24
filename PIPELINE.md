# Jak działa projekt

Instrukcja instalacji i zbierania danych w domu jest w [`README.md`](README.md). Tutaj jest opis
całości: co się dzieje z danymi, dlaczego tak, i które polecenie robi który krok.

## 1. Pomysł w jednym akapicie

Router sam liczy pakiety, które do niego przychodzą (np. nowe połączenia SSH, ICMP, UDP,
skanowanie portów). Co 2 sekundy bierzemy **o ile każdy licznik urósł**. Te kilka liczb
trafia do bardzo małej sieci neuronowej impulsowej (SNN): 9 wejść, 12 neuronów ukrytych,
1 wyjście „atak”. Sieć pamięta trochę przeszłości (napięcie neuronów), więc widzi, czy coś
trwa dłużej. Gdy neuron wyjściowy „strzela” często (3 razy w ostatnich 5 krokach), router
zapisuje alert, a kontener `snn-logger` go odbiera.

## 2. Droga danych

```
 DOM (VLAN 88)                        KOMPUTER DO TRENINGU                    ROUTER
 router ─► snn_logger.py ─► data/raw/*.csv ─┐
 Kali ─► snn-attacks-pull ► data/attacks/ ──┼─► etykiety ─► trening ─► model.int.json
                dni od `data.test_from` ────┴─► ocena (raport)               │
                                                                             ▼
                                         export_routeros.py ─► routeros/*.rsc ─► router
```

1. **Nagranie** (`snn_logger.py`): jeden wiersz CSV co 2 s, 9 kolumn (opis w `CLAUDE.md`, §5).
2. **Etykiety** (`labels.py`): protokół ataków (skrypt na Kali, a przy atakach
   ręcznych `attack_log.py`) zamienia się na etykietę każdego kroku: `normal`, `scan`, `bruteforce`, `flood` albo `ignore`.
   Kilka kroków wokół każdego ataku dostaje `ignore`, bo zegary i czasy
   startu narzędzi nie są idealnie zgodne. Nagranie bez protokołu jest pomijane.
3. **Więcej danych do nauki** (`augment.py`): ataki z nagrań są „przyklejane” na inne
   kawałki normalnego ruchu, szybciej, wolniej, słabiej, mocniej. Tylko na zbiorze
   treningowym.
4. **Trening** (`train.py`): uczymy zwykłą sieć w PyTorch, ale od początku tak, żeby jej
   wagi były liczbami całkowitymi.
5. **Ocena** (`evaluate.py`): na dniach od `data.test_from` (i na `data/test`), czyli
   nagraniach, których model nigdy nie widział. Porównanie z prostą regułą progową (`baseline.py`).
6. **Eksport** (`export_routeros.py`): wagi zamieniają się w skrypt RouterOS.

## 3. Trzy zasady, których pilnujemy

- **Liczy się model całkowitoliczbowy.** Router umie tylko liczby całkowite (bez ułamków,
  bez `exp`). Model z PyTorcha to tylko narzędzie do nauki. Prawdziwy model to
  `models/<nazwa>.int.json`, a jego wzorcowa wersja to `intsim.py` (czysty Python). Testy
  sprawdzają, że PyTorch, `intsim` i wygenerowany skrypt routera dają **identyczne** wyniki.
- **Zbiór testowy jest nietykalny.** `data/test` i dni od `data.test_from` nigdy nie idą do
  treningu ani do augmentacji. Dane syntetyczne (`syn_*`) nigdy nie trafiają do `data/test`.
- **Trening widzi to samo, co router.** Te same liczniki, ten sam krok 2 s, to samo
  skalowanie wejść (`x = min(przyrost >> shift, cap)`, `features.py`). Wszystkie liczby do
  strojenia są w `config.yaml`.

## 4. Polecenia

| Co | Polecenie |
|---|---|
| środowisko (raz) | `make venv` |
| sprawdzenie całości na danych udawanych | `make demo` |
| testy | `make test` |
| czy skalowanie pasuje do nagrań | `.venv/bin/python -m snn_ids.features fit` |
| trening → skrypty → raport na prawdziwych danych | `make real` |
| trening z danymi syntetycznymi | `.venv/bin/python -m snn_ids.train --include-synthetic` |
| nowe dane syntetyczne | `python tools/make_synthetic.py --real-raw data/raw --real-attacks data/attacks --out data/synthetic` |
| zgodność routera z `intsim` (w `snn-logger`) | `PYTHONPATH=src python -m snn_ids.router_tools replay-check …` |
| czas kroku na routerze (w `snn-logger`) | `PYTHONPATH=src python -m snn_ids.router_tools bench --host 192.168.88.1` |
| alerty (usługa `snn-alerts` w `snn-logger`) | `PYTHONPATH=src python -m snn_ids.alert_listener` |

`make demo` używa **udawanych** danych (`data/placeholder/`). Jego wyniki niczego nie
dowodzą; raport mówi o tym w pierwszej linii.

### Przebieg nocny

| Co | Polecenie |
|---|---|
| porównanie modeli na wszystkich dniach | `make daily` (cron: `tools/daily.sh`) |
| ocena końcowa, **raz**, na dniach testowych | `make final` |

`make daily` sprawdza trzy modele na tych samych danych: SNN, las losowy (`forest.py`) i prosty
próg (`baseline.py`). Każdy dzień ocenia model, który go nie widział (walidacja krzyżowa po
dniach). Wyniki trafiają do `reports/daily/`: `latest.md` (raport), `history.csv` (historia).

- **Lepiej czy gorzej niż wczoraj?** Porównujemy tylko dni wspólne dla obu przebiegów, bo nowy
  dzień to też nowe, może trudniejsze, ataki.
- **Dni testowe:** ustaw `data.test_from` w `config.yaml`. Od tej daty nagrania nie są używane
  ani w treningu, ani w przebiegu nocnym, tylko w `make final`.
- **Kryteria sukcesu** (`success` w `config.yaml`) ustalamy przed `make final`.
- Nagranie bez protokołu ataków jest pomijane. W dniu bez ataków zostaw plik z nagłówkiem.
- Las losowy służy tylko do porównania. Na router się nie zmieści.

## 5. Co jest na routerze

| Skrypt | Kiedy | Co robi |
|---|---|---|
| `counters.rsc` | zbieranie i wdrożenie | 7 reguł, które tylko liczą pakiety (`snn-*`), i wysyłanie logu `system` do `snn-logger` (akcja `snndata`). Nic więcej |
| `home.rsc` | zbieranie | konta tylko do odczytu, DHCP, DNS i NTP dla sieci domowej (pisany ręcznie) |
| `install.rsc` | wdrożenie | wczytuje `counters.rsc` i `snn_step.rsc`, dodaje listy podejrzanych adresów (`snn-src-*`), logi `snnmem` / `snnalert`, harmonogram co 2 s |
| `snn_step.rsc` | wdrożenie | sieć neuronowa: czytanie liczników, obliczenie kroku, decyzja, alert |
| `snn_replay.rsc` | wdrożenie | odtworzenie nagranego fragmentu, żeby porównać router z `intsim` |
| `uninstall.rsc` | awaryjnie | usuwa tylko to, co dodały nasze skrypty (zwykle zamiast tego przywracamy kopię) |

Wszystkie `.rsc` (oprócz `checks.rsc` i `home.rsc`) są **generowane** przez `make export` / `make real`.
Nie poprawiaj ich ręcznie: zmień `config.yaml` albo `export_routeros.py`.

Nazwy akcji logowania mają tylko litery i cyfry (`snndata`, `snnmem`, `snnalert`), bo
RouterOS 7.10 nie przyjmuje tam myślników. To i inne sprawdzone fakty są opisane w
`config.yaml` (`VERIFIED ON RB2011`). Rzeczy niesprawdzone są oznaczone `UNVERIFIED`.

Ostatni etap (blokowanie atakującego) jest domyślnie wyłączony:
`routeros.blocking.enabled` w `config.yaml`.

## 6. Gdzie co jest

| Plik | Rola |
|---|---|
| `config.yaml` | wszystkie liczby do strojenia i sprawdzone fakty o routerze |
| `snn_logger.py`, `attack_log.py` | nagranie (usługa w `snn-logger`), ręczny protokół ataków |
| `containers/`, `monitoring/` | kontenery na Legionie, kontrola i powiadomienia |
| `services/home_traffic.py`, `normal_traffic.py` | ruch normalny w kontenerach `snn-user1` i `snn-user2` |
| `services/snn-attacks-pull` | protokoły ataków z Kali do `snn-logger` |
| `src/snn_ids/labels.py`, `augment.py` | etykiety i dodatkowe dane treningowe |
| `src/snn_ids/features.py` | skalowanie wejść |
| `src/snn_ids/model.py`, `train.py` | model i trening |
| `src/snn_ids/intsim.py` | **wzorcowy** model na liczbach całkowitych |
| `src/snn_ids/export_routeros.py` | generator skryptów `.rsc` |
| `src/snn_ids/baseline.py`, `evaluate.py`, `metrics.py` | porównanie i raport |
| `src/snn_ids/daily.py`, `forest.py`, `tools/daily.sh` | przebieg nocny i las losowy |
| `src/snn_ids/router_tools.py`, `alert_listener.py` | sprawdzenie routera i odbiór alertów w `snn-logger` |
| `tools/make_synthetic.py` | dane syntetyczne z prawdziwych nagrań (tylko do treningu) |
| `tests/` | testy; `rsc_translate.py` uruchamia wygenerowany skrypt routera jako Python |

## 7. Stan prac

- [x] `make demo` działa od początku do końca, `pytest` przechodzi.
- [x] Skalowanie wejść i wyniki sieci są identyczne w PyTorch, `intsim` i w skrypcie routera
      (sprawdzone w testach, nie na routerze).
- [ ] Router daje te same wyniki co `intsim` (`replay-check` na RB2011).
- [ ] Czas kroku zmierzony na RB2011 (`bench`).
- [ ] Raport na prawdziwej sesji testowej (potrzebne dni testowe z domu).

Pierwsza próba `counters.rsc` na RB2011 nie udała się przez myślniki w nazwach akcji
logowania (już poprawione). `snn_step.rsc` i `install.rsc` jeszcze nie działały na routerze.
