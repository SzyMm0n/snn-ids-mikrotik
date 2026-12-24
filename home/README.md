# Zbieranie danych w domu

Router stoi w domu w osobnej sieci (VLAN 88, `192.168.88.0/24`), a normalny ruch i zapis danych
działają na serwerze Legion (Proxmox). Instrukcja laboratorium jest w [`README.md`](../README.md),
opis modelu i potoku w [`PIPELINE.md`](../PIPELINE.md).

## Infrastruktura

```
 sieć domowa (VLAN 1)
       |
 [switch] -- port Legiona: VLAN 1 bez tagu + VLAN 88 z tagiem
       \--- port MikroTika: tylko VLAN 88 bez tagu (PVID 88) --> ether2 na routerze
```

| Maszyna | Rola | Adres w VLAN 88 | Usługi |
|---|---|---|---|
| Legion, `vmbr0.88` | wejście na router, nadzór | 192.168.88.5 | `snn-watch.timer` (co 5 min), `snn-daily.timer` (8:00), `snn-attacks-pull.timer` (23:40 i 00:15), `chrony` |
| 881 `snn-logger` | logger, syslog, alerty, czas | 192.168.88.250 | `snn-logger`, `snn-alerts`, `snn-newday.timer` (północ), `snn-ntp` |
| 882 `snn-user1` | użytkownik „dom": wieczory i weekendy | 192.168.88.21 | `snn-traffic` |
| 883 `snn-user2` | użytkownik „biuro": dni robocze | 192.168.88.22 | `snn-traffic` |
| Kali (maszyna wirtualna) | ataki na router | 192.168.88.40 | opis: [`attacks/`](attacks/README.md) |
| MikroTik | badany router | 192.168.88.1 | API, SSH, WinBox, DNS, DHCP, klient NTP |

| Port na `snn-logger` | Co |
|---|---|
| UDP 5514 | syslog z routera (nieudane logowania SSH) |
| UDP 5515 | alerty `snn-alert` |
| UDP 123 | czas dla VLAN 88 |

| Katalog | Zawartość |
|---|---|
| [`containers/`](containers/) | `install.sh` (Legion), `provision.sh` (wnętrze kontenera, tworzy też usługi systemd), `settings.conf` |
| [`services/`](services/) | generator normalnego ruchu (korzysta z `lab/normal_traffic.py`), `snn-attacks-pull` z timerem (protokoły z Kali) |
| [`monitoring/`](monitoring/) | `snn-health` (w kontenerze), `snn-watch` (na Legionie, powiadomienia ntfy) |
| [`router/`](router/) | `home.rsc`, dodatek do `routeros/counters.rsc` |
| [`attacks/`](attacks/README.md) | tylko opis protokołu ataków |

**Kolejność uruchamiania:** switch → Legion → `install.sh` → router → hasła na routerze → Kali.
Po instalacji wszystko wstaje samo po restarcie.

**Hasła** i adres ntfy losuje `install.sh`. Nie wpisuj ich do repozytorium; nazwy zmiennych są
w [`.env.example`](.env.example).

## Jak wygląda normalny ruch

Model widzi tylko pakiety **do routera**, dlatego nie ma tu serwera plików.

| Czynność | "dom" | "biuro" |
|---|---|---|
| pojedyncze zapytanie DNS | co 12 s | co 9 s |
| „otwarcie strony”: 2–6 zapytań DNS naraz | co 1 min | co 1,5 min |
| ping | co 2 min | co 1 min |
| strona routera (WebFig) | co 30 min | co 20 min |
| logowanie SSH, co piąte z pomyłką w haśle | kilka na dobę | kilka na dobę |
| otwarcie portu WinBox (bez logowania) | kilka na dobę | kilka na dobę |
| odnowienie DHCP (robi to system) | co ok. 15 min | co ok. 15 min |

To średnie przy pełnym tempie. Tempo zależy od godziny (w nocy ok. 10%), dnia tygodnia
i losu: każdy dzień i każdy okres pracy jest trochę inny, z przerwami do 5 minut.
Liczby są na początku [`services/home_traffic.py`](services/home_traffic.py). Podgląd bez wysyłania, w kontenerze 882:

```sh
pct exec 882 -- python3 /usr/local/bin/home_traffic.py --profile dom --router x --plan 14
```

Użytkownicy biorą adres z DHCP, ale zawsze ten sam: router ma dla nich stałe dzierżawy po MAC.

## Krok 1. Switch

| Port | VLAN 1 | VLAN 88 | PVID |
|---|---|---|---|
| Legion | bez tagu | **z tagiem** | 1 |
| MikroTik | **usunięty** | bez tagu | 88 |

Na porcie Legiona taguj tylko 88. VLAN 1 zostaje bez tagu, bo adres Proxmoxa siedzi na
`vmbr0`, które wysyła ruch bez tagu. Gdyby oba były tagowane, straciłbyś dostęp do panelu,
dopóki nie przeniósłbyś adresu na `vmbr0.1`, a `install.sh` nie miałby skąd pobrać pakietów.

Port MikroTika musi być usunięty z VLAN 1. Router ma własny serwer DHCP i inaczej zacząłby
rozdawać adresy w domu. Kabel wepnij w **ether2–ether5**, nie w ether1 (to port WAN).

## Krok 2. Legion

1. GUI: Legion → System → Network → `vmbr0` → zaznacz **VLAN aware**
   (to opcja mostka `vmbr0`, nie interfejsu `vmbr0.88`).
2. Dopisz na końcu `/etc/network/interfaces` interfejs Legiona w VLAN 88 i wykonaj `ifreload -a`:
   ```
   auto vmbr0.88
   iface vmbr0.88 inet static
           address 192.168.88.5/24
           post-up   iptables -I INPUT -i vmbr0.88 -m conntrack --ctstate NEW -j DROP
           post-down iptables -D INPUT -i vmbr0.88 -m conntrack --ctstate NEW -j DROP
   ```
   **Bez `gateway`**, inaczej Legion próbowałby wychodzić do internetu przez MikroTika.
   Reguły `iptables` sprawiają, że Legion może łączyć się z routerem, ale router i Kali
   nie dostaną się tą drogą do panelu ani SSH Proxmoxa.
3. Skopiuj repozytorium na Legiona, zajrzyj do `home/containers/settings.conf`, uruchom jako root:
   ```sh
   home/containers/install.sh
   ```

Na czas instalacji kontenery biorą adres z sieci domowej, żeby pobrać pakiety. Potem są
przełączane do samego VLAN 88 i internetu już nie mają. Na końcu skrypt wypisze polecenie
z hasłem dla routera (krok 3).

## Krok 3. MikroTik

Z Legiona, w katalogu repozytorium (pliki trafiają do Files na routerze):

```sh
ping -c 3 192.168.88.1
scp routeros/counters.rsc home/router/home.rsc admin@192.168.88.1:/
ssh admin@192.168.88.1
```

W terminalu routera:

```
/system backup save name=before-snn-home
/import file-name=counters.rsc
/import file-name=home.rsc
```

Potem wklej dwa polecenia `/user set ... password=...` wypisane przez `install.sh`.

WinBox ze swojego komputera, tunelem przez Legiona: `ssh -L 8291:192.168.88.1:8291 <legion>`,
a w WinBoxie adres `127.0.0.1`.

`home.rsc` dodaje dwa konta tylko do odczytu (logger przez API, `snn-gosc` przez SSH), klienta
NTP, zawęża DHCP do .100–.199 z dzierżawą 30 min, daje kontenerom stałe adresy i wpisuje na sztywno osiem domen, o które pyta generator.

**DNS.** Router odpowiada na te osiem nazw sam, bez internetu. Skrypty tylko pytają, z nikim
się potem nie łączą. Dla modelu to bez różnicy: liczy pakiety UDP *do* routera, a zapytanie
to jeden pakiet niezależnie od odpowiedzi. Sprawdzenie z Kali: `dig @192.168.88.1 files.lab`.

## Krok 4. Zegary (NTP)

```
internet --> Legion (chrony) ==ten sam zegar==> kontenery
                                                   |
                            snn-logger podaje czas w VLAN 88
                                    |                |
                                 MikroTik          Kali
```

- **Legion** synchronizuje się z internetem; Proxmox ma do tego `chrony`. Sprawdź:
  `chronyc tracking` → `Leap status : Normal`.
- **Kontenery**: nic nie ustawiasz. Kontener używa jądra i zegara Legiona.
- **MikroTik**: ustawia to `home.rsc`. Sprawdź: `/system ntp client print` →
  `status: synchronized` (może potrwać kilka minut).
- **Kali** to maszyna wirtualna z własnym zegarem, więc ją trzeba ustawić:

  Na Legionie (`<ID>` = numer maszyny):
  ```sh
  qm set <ID> --net1 virtio,bridge=vmbr0,tag=88
  ```
  W Kali (`ip -br a` pokaże nazwę nowej karty, tu `eth1`):
  ```sh
  sudo nmcli con add type ethernet ifname eth1 con-name vlan88 \
       ip4 192.168.88.40/24 ipv4.never-default yes ipv6.method disabled
  sudo apt install systemd-timesyncd
  sudo mkdir -p /etc/systemd/timesyncd.conf.d
  printf '[Time]\nNTP=192.168.88.250\n' | sudo tee /etc/systemd/timesyncd.conf.d/snn.conf
  sudo systemctl enable systemd-timesyncd && sudo systemctl restart systemd-timesyncd
  timedatectl timesync-status      # Server: 192.168.88.250
  ```
  `never-default` jest ważne: bez niego Kali próbowałaby wychodzić do internetu przez MikroTika.

Strefa czasowa zmienia tylko wyświetlanie. Etykiety zależą od zgodności **loggera i Kali**:
logger sam stempluje każdy wiersz i każdą linię sysloga, więc zegar MikroTika wpływa tylko
na czytelność jego logu. Etykietowanie ma zapas 2 kroków (4 s), a NTP w sieci lokalnej
trzyma różnicę dużo mniejszą.

## Krok 5. Czy działa i co, gdy padnie

`snn_logger.py` sam odbiera syslog z routera, osobnego serwera syslogu nie ma.

| Co się stanie | Kto reaguje |
|---|---|
| logger lub generator się wywróci | systemd uruchamia go ponownie po 10 s, bez limitu |
| Legion się zrestartuje | kontenery i usługi wstają same |
| router zniknie | logger ponawia połączenie co kilka sekund; w danych zostaje luka |
| usługa „działa", ale nie ma danych | `snn-watch` sprawdza wiek ostatniego wiersza i wysyła próbną linię syslogu; alert na telefon |
| padnie cały Legion albo internet | nie przyjdzie raport o 8:00: cisza rano oznacza problem |

Alerty idą przez ntfy.sh, jeśli zgodzisz się na to w `install.sh`. Adres tematu działa jak hasło.

```sh
snn-watch status            # pełny stan teraz
snn-watch test              # próbny alert
snn-watch export /root/snn  # kopia wszystkich danych
```

**Po restarcie Legiona** sprawdź:

1. `chronyc tracking` → `Leap status : Normal`,
2. `snn-watch status` → same `OK`, także po godzinie,
3. na Kali `timedatectl timesync-status` → serwer `192.168.88.250`.

Pierwszego dnia zrób też jedno błędne logowanie `ssh test@192.168.88.1`: w CSV `ssh_fail` powinno
pokazać 1. Zrób `export` co kilka dni na inny komputer, bo Legion ma jeden dysk.

## Krok 6. Protokoły ataków z Kali

`snn-attacks-pull` działa na Legionie, bo Kali nie może sama połączyć się z Legionem (reguła
`iptables` z kroku 2). O 23:40, po ostatnim ataku, pobiera protokoły i wkłada je do kontenera
`snn-logger`; o 00:15 próbuje drugi raz. Kopiuje tylko zakończone dni i nie usuwa wierszy
dopisanych ręcznie w kontenerze. Brak protokołu, zły format lub brak połączenia zgłasza przez ntfy.

Ruch Legion → Kali nie przechodzi przez liczniki routera, bo obie maszyny są w tej samej sieci.

**Kali.** Zainstaluj `rsync` i włącz SSH (`sudo systemctl enable --now ssh`).

**Legion**, jako root, w katalogu repozytorium. Osobny klucz, bez hasła, bo używa go timer:

```sh
apt install rsync
ssh-keygen -t ed25519 -N '' -C snn-attacks -f /root/.ssh/snn-attacks
cat /root/.ssh/snn-attacks.pub
```

**Kali**, w `~/.ssh/authorized_keys` jedna linia: klucz działa tylko z Legiona i tylko do odczytu
tego katalogu (ścieżkę do `rrsync` pokaże `command -v rrsync`):

```
restrict,from="192.168.88.5",command="/usr/bin/rrsync -ro /home/<użytkownik>/MikroTikLab/data/attacks" <zawartość snn-attacks.pub>
```

**Legion.** Pierwsze połączenie zapisuje klucz hosta Kali; porównaj odcisk z tym, co na Kali pokaże
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Potem `rrsync` odmówi, i tak ma być:

```sh
ssh -i /root/.ssh/snn-attacks <użytkownik>@192.168.88.40
echo 'KALI=<użytkownik>@192.168.88.40' > /etc/snn-attacks.conf
install -m 755 home/services/snn-attacks-pull /usr/local/bin/
install -m 644 home/services/snn-attacks-pull.service home/services/snn-attacks-pull.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now snn-attacks-pull.timer
```

Sprawdzenie: `snn-attacks-pull` od razu kopiuje wszystkie zakończone dni i wypisuje `OK` przy każdym
nowym pliku. Późniejsze przebiegi: `journalctl -u snn-attacks-pull`.

## Droga danych

```
router ──► snn-logger: /var/lib/snn/raw/<data>_dom_counters.csv ──┐
Kali: ~/MikroTikLab/data/attacks/<data>_dom_attacks.csv ──────────┴─► potok: tools/daily.sh (cron)
```

1. Jedna sesja to jeden dzień (ok. 2 MB, 43 200 wierszy). Nazwa sesji w obu plikach musi być
   **taka sama**. Nowa sesja zaczyna się o północy.
2. Protokół ma kolumny `start_iso,end_iso,type,notes`, gdzie `type` to `scan`, `bruteforce`,
   `flood` albo `ignore`. Atak z dwóch podakcji to **dwa wiersze**.
3. Dzień **bez pliku** protokołu potok pomija. Atak **bez wiersza** w istniejącym protokole
   zostanie uznany za normalny ruch.
4. Kilka razy w ciągu dwóch tygodni zaloguj się ręcznie przez WinBox. Generator tylko otwiera
   i zamyka jego port, a prawdziwa sesja wygląda dla liczników trochę inaczej.
5. Ruch domowy ma inne tempo niż ten z laboratorium. Trenuj na obu rodzajach sesji, a do
   `data/test` daj też sesję z laboratorium.
6. Nie aktualizuj repo w kontenerach w trakcie; użyty commit jest w `/opt/snn/COMMIT`.

## Potok nocny

Działa na procesorze, bez karty graficznej. Potrzebne: `git`, `make`, `rsync`, klient SSH
i [`uv`](https://docs.astral.sh/uv/).

```sh
git clone -b home https://github.com/SzyMm0n/snn-ids-mikrotik && cd snn-ids-mikrotik
make venv && make test
```

Cron, po północy, gdy plik z dnia jest już zamknięty. `SNN_DATA_SRC` to katalog z podkatalogami
`raw/` i `attacks/`, lokalny albo dostępny przez SSH:

```
30 0 * * * SNN_DATA_SRC=<katalog z raw/ i attacks/> <repo>/tools/daily.sh
```

Wynik rano: `reports/daily/latest.md`. Błędy: `reports/daily/cron.log`.

**Jeszcze nieustalone** (`install.sh` tego nie robi):

- gdzie działa potok: zestaw tworzy tylko trzy kontenery z tabeli,
- jak potok czyta dane z `snn-logger`: konto `snn` jest systemowe, bez hasła i klucza SSH.
  Gotowa droga to `snn-watch export KATALOG` na Legionie; dane są wtedy w `KATALOG/logger/`.

## Gdy router przestanie wysyłać dane

Po dziurze dłuższej niż 3 kroki pierwszy wiersz sam dostaje etykietę `ignore`. Jeśli w czasie
wysycenia zostały jakieś niepewne wiersze, dopisz na końcu protokołu ataków w `snn-logger`
(`/var/lib/snn/attacks/`), po 00:15 następnego dnia, wiersz typu `ignore`
z początkiem i końcem dziury. Zapisany początek floodu zostaje atakiem.

## Cofnięcie

Router: `/system backup load name=before-snn-home`. Legion (kasuje dane, najpierw `export`):

```sh
systemctl disable --now snn-watch.timer snn-daily.timer snn-attacks-pull.timer
ifdown vmbr0.88      # potem usuń jego wpis z /etc/network/interfaces
for i in 881 882 883; do pct stop $i; pct destroy $i; done
```
