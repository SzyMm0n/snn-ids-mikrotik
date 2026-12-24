# SNN-IDS na MikroTik RB2011: przygotowanie i uruchomienie

Wykrywacz ataków, który działa **na samym routerze**. Router co 2 sekundy liczy pakiety,
a mała sieć neuronowa (SNN, liczona tylko na liczbach całkowitych) decyduje, czy to atak.
Jak to wszystko działa w środku: [`PIPELINE.md`](PIPELINE.md).
Zbieranie danych w domu (gałąź `home`): [`home/README.md`](home/README.md).

Mamy tylko jeden router: **RB2011 z RouterOS 7.10**, dostępny na 2-godzinnych zajęciach.
Nie ma routera testowego, więc wszystko, co da się zrobić bez routera, robimy w domu.

## 1. Jak wygląda sieć w laboratorium

```
                 ┌─────────────────────────────────────────────┐
                 │ MikroTik RB2011 (RouterOS 7.10) 192.168.88.1│
                 │ reguły snn-* tylko LICZĄ pakiety do routera │
                 └──┬────────────┬─────────────┬────────────┬──┘
                ether2–ether5 (WinBox zawsze przez IP, nie przez MAC)
         ┌──────────┴──┐ ┌───────┴─────┐ ┌─────┴──────┐ ┌───┴──────────────────┐
         │ PC1         │ │ PC2         │ │ PC3 Kali   │ │ PC4 (adres z DHCP)   │
         │ serwer      │ │ zwykły      │ │ atakujący  │ │ snn_logger.py        │
         │ plików      │ │ użytkownik  │ │            │ │ attack_log.py        │
         └─────────────┘ └─────────────┘ └────────────┘ └──────────────────────┘
```

- **PC4** zbiera dane: co 2 s pyta router o liczniki (API, TCP 8728) i odbiera od niego
  log o nieudanych logowaniach SSH (syslog, UDP 5514).
- **PC1–PC3** robią „normalny ruch” (DNS, ping, strona routera, pobieranie plików).
- **Kali** atakuje **tylko router**.

Model widzi tylko ruch **do routera**. Ruch między komputerami go omija.

## 2. Przygotowanie w domu

### 2.1 Komputer do treningu (raz)

Potrzebny Python 3.11+ i [`uv`](https://docs.astral.sh/uv/).

```sh
make venv      # tworzy .venv i instaluje wszystko
make demo      # cały potok na danych udawanych + testy; musi skończyć się "demo done"
```

`make demo` nic nie mówi o prawdziwym wykrywaniu. Sprawdza tylko, że wszystko działa.

### 2.2 PC4, laptop loggera

```sh
pip install librouteros pyyaml     # nic więcej nie trzeba (bez torcha)
git pull                           # aktualne repozytorium
```

Zapora PC4 musi wpuszczać **UDP 5514** (dane) i **UDP 5515** (alerty, lab 2).
Linux: `sudo ufw allow 5514:5515/udp`. Windows: reguła przychodząca dla Pythona.

### 2.3 PC1–PC3, ruch normalny

Wystarczy sam Python. Router nie wymaga żadnej konfiguracji. Na każdym komputerze w
`lab/start_normal.sh` (Linux/macOS) albo `lab\start_normal.ps1` (Windows) sprawdź adres
routera i serwera plików, a potem zrób próbę na sucho (nic nie wysyła):

```sh
lab/start_normal.sh user --dry-run
powershell -ExecutionPolicy Bypass -File lab\start_normal.ps1 -Role user -DryRun
```

Więcej: [`lab/NORMAL_TRAFFIC.md`](lab/NORMAL_TRAFFIC.md).

## 3. Laboratorium

**W domu, przed zajęciami (bez routera)**
- [ ] PC4 (laptop loggera): Python, `pip install librouteros pyyaml`, aktualne repozytorium.
- [ ] `pytest` przechodzi.
- [ ] Role przydzielone: operator routera, operator loggera, protokolant (`attack_log.py`),
      atakujący (Kali), użytkownicy ruchu normalnego.
- [ ] Plan ataków wydrukowany (punkt „Nagranie” niżej).

**Laboratorium, 0–15 min: przygotowanie**
1. Kable: komputery do ether2–ether5. W WinBox → Log nie może być powtarzających się
   `link up/down`; jeśli są, wymień kabel albo port.
2. WinBox łączymy **przez IP 192.168.88.1**, nie przez MAC (MAC daje stały szum UDP).
3. Kopia zapasowa: `/system backup save name=before-snn`.
4. Na PC4 sprawdź swój adres (`ipconfig` / `ip a`).
5. W terminalu routera:
   ```
   /user group add name=snn-read policy=read,api
   /user add name=snn-logger group=snn-read password=<hasło>
   /ip service set api disabled=no
   ```
6. Wgraj `counters.rsc` (WinBox → Files), potem:
   ```
   /import file-name=counters.rsc
   /system logging action set [find name="snndata"] remote=<IP_PC4>
   ```
7. PC4: zapora przepuszcza UDP 5514. Start loggera:
   `python snn_logger.py --host 192.168.88.1 --session <data>_s1`
8. Test: jedno błędne logowanie `ssh test@192.168.88.1` → w CSV `ssh_fail = 1`.

**15–75 min: nagranie treningowe** („Nagranie”)
- Ruch normalny na pozostałych komputerach od początku do końca.
- Każdy atak: protokolant `start …` w `attack_log.py`, atak, `stop`, potem 2–3 min przerwy.
- Atakujemy **tylko router** i **nieistniejącego użytkownika** (np. `test`), nigdy `admin`.
- Kolejność: nmap szybki, nmap `-T2` (wolny), hydra 1, 4 i 16 wątków, krótkie floody
  ICMP, UDP i SYN (najwyżej 20–30 s każdy, niskie tempo; przerwać, gdy router zwalnia).

**75–100 min: sesja testowa**
- Nowa nazwa sesji, logger z `--out-dir data/test`, ruch normalny i 3–4 ataki w innym
  tempie niż wcześniej.

**100–120 min: zakończenie**
- Stop loggera, skopiuj pliki z `data/` na dysk zespołu.
- Przywrócenie routera: `/system backup load name=before-snn` (router się zrestartuje).

Ściąga do `attack_log.py` (uruchamiany na PC4 z tą samą nazwą sesji co logger):
`python attack_log.py --session <data>_s1`, potem `start scan nmap szybki` … `stop`,
`ignore <powód>` przy kłopotach (np. zawieszony router), na końcu `quit`.

## 4. Po laboratorium: trening i wynik

Pliki z dysku zespołu wrzuć na komputer do treningu: nagrania do `data/raw/` i
`data/test/`, protokoły ataków do `data/attacks/`. **Danych nie dodajemy do gita**
(repozytorium jest publiczne).

```sh
.venv/bin/python -m snn_ids.features fit   # czy skalowanie wejść pasuje do nagrań
make real                                  # trening → skrypty dla routera → raport
```

Wynik: `reports/snn_ids_o1.md` (SNN kontra zwykły próg) i nowe `routeros/*.rsc`.

**Dane syntetyczne** (sztucznie złożone z prawdziwych nagrań, opis w
[`README_dane_syntetyczne.md`](README_dane_syntetyczne.md)) są domyślnie wyłączone:

```sh
.venv/bin/python -m snn_ids.train --include-synthetic                  # trening z nimi
python tools/make_synthetic.py --real-raw data/raw --real-attacks data/attacks \
    --out data/synthetic                                                # nowe z nowych nagrań
```

Pliki `syn_*` nigdy nie mogą trafić do `data/test`; program to sprawdza.

Po nagraniu wolnego skanu (`nmap -T2`) odczytaj, od ilu `syn_new` na krok kolumna `psd`
zaczyna rosnąć, i wpisz to w `config.yaml` (`synthetic.psd_min_syn`).

## 5. Laboratorium 2: SNN na routerze

Przed zajęciami przenieś z komputera do treningu na PC4 (pendrive / dysk zespołu) pliki,
których nie ma w gicie albo które `make real` zmienił:
`models/snn_ids_o1.int.json`, `routeros/*.rsc` (razem z `snn_replay.rsc`) i
`data/test/<sesja>_counters.csv`, ten sam, który był użyty przy `make real`.

1. Kroki 1–5 z punktu 3 (kable, WinBox przez IP, kopia, adres PC4, użytkownik i API).
2. Wgraj `counters.rsc`, `snn_step.rsc`, `install.rsc`, `snn_replay.rsc`, potem:
   ```
   /import file-name=install.rsc
   /system logging action set [find where name="snndata" or name="snnalert"] remote=<IP_PC4>
   ```
3. **Czy router liczy dokładnie to samo co komputer?** Na routerze
   `/import file-name=snn_replay.rsc` i `:global snnReplay; $snnReplay`, potem na PC4:
   ```sh
   PYTHONPATH=src python -m snn_ids.router_tools replay-check models/snn_ids_o1.int.json data/test/<sesja>_counters.csv --host 192.168.88.1
   ```
   Ma wypisać `OK … bit for bit`. Plik CSV musi być ten sam, co przy `make real`.
4. **Ile trwa jeden krok?** Na routerze `:global snnBench; $snnBench`, potem na PC4
   `PYTHONPATH=src python -m snn_ids.router_tools bench --host 192.168.88.1`
   (cel: poniżej 300 ms).
5. **Wykrywanie na żywo:** na PC4 `PYTHONPATH=src python -m snn_ids.alert_listener`.
   Kali powtarza ataki, na PC4 powinny pojawić się linie `snn-alert …` z adresem Kali.
6. Koniec: `/system backup load name=before-snn`.

## 6. Gdy coś nie działa

| Objaw | Co zrobić |
|---|---|
| logger: `Connection refused` | `--api-port` to port API (8728), nie syslog; na routerze `/ip service print` (czy `api` włączone); czy `--host` to adres routera |
| logger: `missing snn rules on router` | nie zaimportowano `counters.rsc` |
| logger: `first reading failed … total-entries` | logger nie odczytał conntrack, więc nie wystartował; sprawdź grupę użytkownika (`read,api`) |
| `ssh_fail` ciągle 0 | zapora PC4 (UDP 5514); adres w akcji `snndata` (`/system logging action print`); co naprawdę dochodzi, widać w `<sesja>_syslog_raw.log` |
| w logu routera ciągle `link up/down` | kabel albo port |
| `labels.py`: „rows are 1.00 s apart” | nagrano z innym `--interval`; zostaw domyślne 2 s |
| etykiety nie pasują do danych | `attack_log.py` działał na innym komputerze niż logger |
| brak alertów (lab 2) | zapora PC4 (UDP 5515), adres w akcji `snnalert`, `/system scheduler print` (czy jest `snn-step`) |
