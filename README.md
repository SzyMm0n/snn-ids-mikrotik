# SNN-IDS na MikroTik RB2011: architektura laboratorium i procedura krok po kroku

System wykrywania włamań oparty na impulsowej sieci neuronowej (SNN), który działa **na
samym routerze**, w skrypcie RouterOS. Ten plik opisuje, jak przeprowadzić laboratorium:
architekturę, role osób i kolejne kroki. Szczegóły techniczne potoku (trening, eksport,
testy) są w [`PIPELINE.md`](PIPELINE.md), a pełne założenia projektu w [`CLAUDE.md`](CLAUDE.md).
Repozytorium jest wyłącznie defensywne: nie zawiera kodu ataków.

## 1. Architektura laboratorium

Adresy IP są przykładowe. Prawdziwe wpisz w `config.yaml` (`routeros.syslog.remote`,
`routeros.blocking.whitelist`) i wygeneruj skrypty ponownie (`make export`).

```
                    ┌──────────────────────────────────────────────────┐
                    │ MikroTik RB2011, RouterOS 7.10   192.168.88.1    │
                    │  • reguły snn-* na górze łańcucha input          │
                    │    (tylko liczą pakiety, nic nie blokują)        │
                    │  • [lab 2] snn_step: SNN co 2 s, alerty          │
                    └────┬────────────┬─────────────┬─────────────┬────┘
                         │            │             │             │
          ┌──────────────┴───┐ ┌──────┴────────┐ ┌──┴──────────┐ ┌┴─────────────────────────┐
          │ PC1              │ │ PC2           │ │ PC3 Kali    │ │ PC4 stanowisko logujące  │
          │ serwer plików    │ │ zwykły        │ │ najpierw    │ │ 192.168.88.10            │
          │ 192.168.88.20    │ │ użytkownik    │ │ „normalny”, │ │ • serwer syslog          │
          │                  │ │ 192.168.88.30 │ │ potem atak  │ │ • snn_logger.py          │
          └──────────────────┘ └───────────────┘ │ .40         │ │ • attack_log.py          │
                                                 └─────────────┘ │ • alert_listener (lab 2) │
                                                                 └──────────────────────────┘
```

Przepływy, które mają znaczenie:

| Skąd → dokąd | Co | Do czego |
|---|---|---|
| PC4 → router, TCP 8728 (API) | `snn_logger.py` co 2 s czyta liczniki `snn-*` i liczbę połączeń w conntrack | wiersz CSV z danymi |
| router → PC4, UDP 5514 (syslog) | temat `system`, w tym linie „login failure … via ssh” | kolumna `ssh_fail` |
| router → PC4, UDP 5515 (syslog) | linie `snn-alert …` (dopiero po wdrożeniu SNN) | `alert_listener` |
| PC3 (Kali) → **adres routera** | skanowanie, zgadywanie haseł SSH, flood | to ma wykryć SNN |

Jeśli PC4 już teraz odbiera syslog z MikroTika (np. rsyslog na porcie 514), zostaw to bez
zmian. Nasze skrypty dodają osobne akcje logowania na portach 5514 i 5515.

**Model widzi tylko ruch kierowany do samego routera** (łańcuch `input`). Ruch PC2 ↔ PC1
(pobieranie plików z serwera) przechodzi przez router, ale do liczników nie trafia. „Ruch
normalny” z punktu widzenia modelu to więc to, co komputery wysyłają do routera: DHCP, DNS
(jeśli router jest serwerem DNS), NTP, ping bramy, logowanie administratora przez
WinBox/SSH i rozgłoszenia MNDP. Taki ruch musi występować w nagraniach. Konfiguracja sieci
(DNS, DHCP itd.) musi być taka sama podczas zbierania danych i podczas wdrożenia.

## 2. Pliki, których używa się w laboratorium

| Plik | Gdzie działa | Rola |
|---|---|---|
| `routeros/checks.rsc` | CHR (przed laboratorium) | sprawdza nazwy właściwości i tekst komunikatów w RouterOS 7.10 |
| `routeros/counters.rsc` | router | reguły liczące `snn-*` na górze `input` oraz syslog tematu `system` → PC4:5514 |
| `snn_logger.py` | PC4 | API + syslog → `data/raw/<sesja>_counters.csv` (wiersz co 2 s) |
| `attack_log.py` | PC4 | okna ataków wpisywane na żywo → `data/attacks/<sesja>_attacks.csv` |
| `routeros/install.rsc`, `snn_step.rsc` | router (lab 2) | wgrywa SNN, harmonogram co 2 s, alerty → PC4:5515 |
| `routeros/snn_replay.rsc` | router (lab 2) | dowód, że router liczy dokładnie to samo co `intsim` |
| `routeros/uninstall.rsc` | router | usuwa wszystko o nazwie `snn-*` |
| `src/snn_ids/alert_listener.py` | PC4 (lab 2) | wyświetla alerty i pokazuje powiadomienie |
| `lab/normal_traffic.py` + `start_normal.ps1` / `start_normal.sh` | PC1, PC2, PC3 | normalny ruch (Windows, Linux, macOS), opis w [`lab/NORMAL_TRAFFIC.md`](lab/NORMAL_TRAFFIC.md) |
| `lab/router_lab_services.rsc` | router (raz) | serwer DNS/NTP dla LAN, potrzebny normalnemu ruchowi |

Pliki `.rsc` w `routeros/` (oprócz `checks.rsc`) są **generowane** z `config.yaml` przez
`make export`. Nie edytuj ich ręcznie: zmień `config.yaml` i wygeneruj je ponownie.

## 3. Role (12 osób, jedna sesja)

| Rola | Stanowisko | Zadanie |
|---|---|---|
| administrator routera | WinBox/terminal | kopia zapasowa, import skryptów, kontrola reguł |
| operator loggera | PC4 | uruchamia i pilnuje `snn_logger.py` (ostrzeżenia, ponowne połączenia) |
| protokolant | PC4 | prowadzi `attack_log.py`: `start` / `stop` dokładnie wtedy, gdy atak się zaczyna i kończy |
| atakujący | PC3 (Kali) | najpierw zachowuje się jak zwykły użytkownik, potem wykonuje ataki według planu i głośno mówi „start” i „stop” |
| użytkownicy | PC1, PC2 | generują normalny ruch (patrz punkt 5.2) |
| obserwator | dowolne | notuje anomalie (zawieszenie, odłączony kabel) → okno `ignore` |

`snn_logger.py` i `attack_log.py` **muszą działać na tym samym komputerze (PC4)**. Oba
zapisują czas z jego zegara, więc etykiety pasują do danych nawet wtedy, gdy zegar routera
się spieszy.

## 4. Przed laboratorium (w domu, na CHR)

1. Środowisko na komputerze do treningu: `make venv`, a potem `make demo` (sprawdza cały
   potok na danych zastępczych i generuje `routeros/*.rsc`).
2. W `config.yaml` wpisz adres PC4 (`routeros.syslog.remote`, `routeros.blocking.whitelist`)
   i uruchom `make export`.
3. Na CHR wgraj `routeros/checks.rsc` i wykonaj `/import file-name=checks.rsc`. Wyniki wpisz
   w `config.yaml` tam, gdzie jest `VERIFY ON CHR` (nazwa właściwości conntrack, tekst
   komunikatu o nieudanym logowaniu SSH, `:timestamp`, uprawnienia skryptu). Potem jeszcze
   raz `make export`.
4. **Próba generalna na CHR:** wykonaj kroki 5.1 i 5.3 na CHR zamiast na RB2011. Jedno
   błędne logowanie SSH powinno dać `ssh_fail = 1` w CSV.
5. Przygotuj normalny ruch: na routerze `lab/router_lab_services.rsc`, a na PC1–PC3 Python
   i ustawienia w `lab/start_normal.*` (szczegóły: [`lab/NORMAL_TRAFFIC.md`](lab/NORMAL_TRAFFIC.md), p. 3).
6. Przygotuj PC4: Python 3.11+, `pip install librouteros pyyaml` (torch nie jest potrzebny),
   skopiuj na niego repozytorium. Zapora PC4 musi przepuszczać przychodzący ruch **UDP 5514
   i 5515** (Linux: `sudo ufw allow 5514:5515/udp`, Windows: reguła przychodząca dla
   Pythona).

## 5. Laboratorium 1: zbieranie danych

### 5.1 Przygotowanie routera (ok. 15 min)

W terminalu routera (WinBox → New Terminal):

```
# 1. kopia zapasowa – pobierz oba pliki na PC4 (Files → Download)
/export file=before-snn
/system backup save name=before-snn

# 2. użytkownik tylko do odczytu dla loggera (ręcznie, żeby hasło nie trafiło do pliku)
/user group add name=snn-read policy=read,api
/user add name=snn-logger group=snn-read password=<hasło>
/ip service set api disabled=no address=192.168.88.10/32
```

3. Wgraj `routeros/counters.rsc` na router (WinBox → Files → przeciągnij plik albo
   `scp routeros/counters.rsc admin@192.168.88.1:`) i wykonaj:
   ```
   /import file-name=counters.rsc
   /ip firewall filter print stats where comment~"snn-"
   /system logging print
   ```
   Reguły `snn-*` powinny być na samej górze łańcucha `input`, a w logowaniu powinna być
   akcja `snn-syslog-data` (temat `system`).

### 5.2 Sesja nagraniowa (45–60 min, jedna sesja = jeden plik)

Na PC4, w dwóch terminalach, z **tą samą nazwą sesji**:

```sh
# terminal 1 – logger (wiersz co 2 s; co 10 wierszy wypisuje podgląd)
export SNN_PASSWORD='<hasło snn-logger>'
python snn_logger.py --host 192.168.88.1 --session 2026-12-15_s1

# terminal 2 – protokół ataków
python attack_log.py --session 2026-12-15_s1
```

Nie zmieniaj `--interval`: domyślne 2 s to krok modelu i interwał harmonogramu na routerze.
Dane nagrane z innym krokiem `labels.py` odrzuci.

Przebieg sesji:

| Czas | Co się dzieje | `attack_log.py` |
|---|---|---|
| 0–15 min | **tylko ruch normalny**, także Kali (patrz niżej) | nic |
| potem | atak 1 według planu | `start scan wolny, 100 portów` … `stop` |
| ≥ 3 min | przerwa, ruch normalny | nic |
| … | kolejne ataki z przerwami | `start bruteforce …` / `start flood …` … `stop` |
| coś poszło nie tak | zawieszenie routera, odłączony kabel, restart loggera | `ignore <powód>` … `stop` |
| koniec | | `quit`, potem Ctrl-C w loggerze |

Normalny ruch generują skrypty z katalogu `lab/`, uruchomione na PC1–PC3 **3 minuty przed
loggerem** i działające do końca sesji. Opis czynności, ścieżek i komend dla Windows oraz
Linux/macOS jest w [`lab/NORMAL_TRAFFIC.md`](lab/NORMAL_TRAFFIC.md). Skrótowo:

```
PC1:  lab/start_normal.sh fileserver   |  powershell -ExecutionPolicy Bypass -File lab\start_normal.ps1 -Role fileserver
PC2:  lab/start_normal.sh user         |  powershell -ExecutionPolicy Bypass -File lab\start_normal.ps1 -Role user
PC3:  lab/start_normal.sh kali
```

Ruch normalny, który powinien być widoczny (to jest ruch **do routera**):
- wszystkie PC: ping bramy, zapytania DNS i NTP (jeśli router pełni te role), odnowienie
  DHCP;
- PC2: od czasu do czasu logowanie administratora przez WinBox lub SSH, **czasem z błędnym
  hasłem**. Takie „trudne przypadki” uczą model, że pojedyncza pomyłka to jeszcze nie atak;
- PC1/PC2: zwykła praca z serwerem plików (routera nie widać w licznikach, ale tak wygląda
  realne laboratorium);
- Kali przez pierwsze minuty robi to samo co PC2.

Plan ataków (wszystkie wyłącznie na adres routera, za zgodą prowadzącego). Każdy wariant
musi pojawić się w **co najmniej jednej sesji treningowej**, bo model nie nauczy się rodzaju
ataku, którego nigdy nie widział:

| Typ (`attack_log`) | Warianty do nagrania | Uwagi |
|---|---|---|
| `scan` | wolny i szybki skan portów TCP; skan różnych zakresów | 1–3 min |
| `bruteforce` | zgadywanie haseł SSH: mało i dużo równoległych prób | 1–3 min |
| `flood` | ICMP, UDP i SYN, każdy osobno | krótko (30–60 s): RB2011 ma słaby CPU |

Wskazówki:
- protokolant wpisuje `start` w chwili, gdy atakujący mówi „start”, i `stop`, gdy narzędzie
  się zakończy. Kilka sekund niedokładności nie szkodzi: wokół okien jest margines
  `ignore` (`labels.margin_steps`);
- jeśli logger wypisuje `running late` / `skipped` podczas floodu, router nie nadąża. Przy
  dłuższym zawieszeniu oznacz ten czas jako `ignore`;
- logger sam łączy się ponownie po zerwaniu połączenia, a lukę zapisuje w
  `<sesja>_logger_events.log`.

**Sesja testowa:** co najmniej jedna sesja (np. ostatnia w danym dniu, również ze
wszystkimi typami ataków) idzie do zbioru testowego. Model nigdy jej nie zobaczy podczas
treningu:

```sh
python snn_logger.py --host 192.168.88.1 --session 2026-12-15_s4 --out-dir data/test
python attack_log.py --session 2026-12-15_s4        # protokół jak zwykle do data/attacks
```

### 5.3 Po sesji

Pliki z PC4 trafiają do repozytorium na komputerze treningowym:
- `data/raw/<sesja>_counters.csv` (lub `data/test/…`): dane;
- `data/attacks/<sesja>_attacks.csv`: etykiety;
- `<sesja>_syslog_raw.log` i `<sesja>_logger_events.log`: do diagnostyki, nie do treningu.

Router może zostać z `counters.rsc` do następnego laboratorium albo można go posprzątać:
`/import file-name=uninstall.rsc` (patrz 6.5).

## 6. Po laboratorium 1: trening

```sh
.venv/bin/python -m snn_ids.features fit      # czy skalowanie wejść pasuje do ruchu normalnego
make real                                     # trening → eksport → ewaluacja na data/test
```

Wynik trafia do `reports/snn_ids_o1.md` (SNN kontra prosty próg; wykrywalność dla każdego
typu ataku, fałszywe alarmy na godzinę, mediana czasu wykrycia) oraz `routeros/*.rsc`
z wagami prawdziwego modelu.

## 7. Laboratorium 2: SNN na routerze

1. Kopia zapasowa jak w 5.1. Wgraj `counters.rsc`, `snn_step.rsc`, `install.rsc` i
   `snn_replay.rsc`, a potem `/import file-name=install.rsc`.
2. **Test zgodności (replay):** router przelicza zapisany fragment sesji testowej. Wynik musi
   być identyczny bit w bit z `intsim`:
   ```
   /import file-name=snn_replay.rsc
   :global snnReplay; $snnReplay
   ```
   Na komputerze z repozytorium:
   ```sh
   .venv/bin/python -m snn_ids.router_tools replay-check models/snn_ids_o1.int.json data/test/<sesja>_counters.csv --host 192.168.88.1
   ```
   Plik CSV musi być ten sam, który był podany przy `make real` / `export_routeros --replay`.
3. **Pomiar czasu:** `:global snnBench; $snnBench` na routerze, potem
   `python -m snn_ids.router_tools bench --host 192.168.88.1` (cel: poniżej 300 ms na krok).
4. **Detekcja na żywo:** na PC4
   ```sh
   PYTHONPATH=src python -m snn_ids.alert_listener       # UDP 5515
   ```
   Równolegle możesz nagrywać nową sesję testową loggerem (porty się nie gryzą). Atakujący
   powtarza ataki. Oczekiwany wynik: linie `snn-alert type=attack …`, a po nich
   `snn-alert-src list=… ip=192.168.88.40`, czyli adres atakującego (etap 2).
   Blokowanie (etap 3) jest domyślnie wyłączone (`routeros.blocking.enabled`).
5. **Sprzątanie:** `/import file-name=uninstall.rsc`, potem `/export file=after-snn`, a na
   PC4 `diff before-snn.rsc after-snn.rsc`. Różnić się może tylko pierwsza linia z datą.
   Użytkownika `snn-logger`, grupę `snn-read` i ustawienie usługi API usuwa się ręcznie
   (komendy są w komentarzu `uninstall.rsc`).

## 8. Gdy coś nie działa

| Objaw | Przyczyna / co zrobić |
|---|---|
| `missing snn rules on router` | nie zaimportowano `counters.rsc` (5.1) |
| ostrzeżenie o conntrack, pusta kolumna | zła nazwa właściwości: `checks.rsc`, `config.yaml`, `make export` |
| `ssh_fail` stale 0 | zapora PC4 (UDP 5514), zły adres w `config.yaml`, brak `snn-syslog-data` w `/system logging print`. W `<sesja>_syslog_raw.log` widać, co faktycznie dochodzi. Tekst komunikatu sprawdź przez `checks.rsc` |
| `labels.py`: „rows are 1.00 s apart … --interval 2” | sesję nagrano z innym `--interval` |
| `labels.py`: „empty values in …” | logger nie odczytał kolumny (zwykle `conntrack`) |
| brak alertów w `alert_listener` | zapora PC4 (UDP 5515), `/system scheduler print` (czy jest `snn-step`), `/log print where message~"snn"` |
| etykiety „przesunięte” względem danych | `attack_log.py` działał na innym komputerze niż logger |

Przed każdą pracą na prawdziwym RB2011: `/export file=…` oraz `/system backup save`.
