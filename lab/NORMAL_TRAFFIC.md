# Ruch normalny w laboratorium: czynności, ścieżki i skrypty

Model uczy się odróżniać atak od **normalnej** pracy sieci, więc normalny ruch musi być
w nagraniach: realistyczny, powtarzalny i taki sam w każdej sesji. Ten katalog zawiera
skrypty, które go generują na Windows, Linux i macOS:

| Plik | Rola |
|---|---|
| `normal_traffic.py` | generator (sam Python 3.8+, bez dodatkowych pakietów); tryb `serve` = serwer plików |
| `start_normal.ps1` | uruchamianie na **Windows** (PowerShell) |
| `start_normal.sh` | uruchamianie na **Linux / macOS** (bash) |
| `router_lab_services.rsc` | jednorazowa konfiguracja routera: serwer DNS i NTP dla LAN, lokalne nazwy |

Skrypty są wyłącznie „łagodne”: zapytania DNS i NTP, ping, otwarcie strony routera,
pobieranie plików i rzadkie logowanie administratora. Kierują ruch tylko do routera i do
serwera plików (PC1).

## 1. Co widzi model, a czego nie

Liczniki `snn-*` stoją w łańcuchu **input**, więc widzą tylko pakiety adresowane **do samego
routera**. Ruch między komputerami przechodzi przez router (bridge/forward) i do liczników
nie trafia.

```
PC2 ──DNS/NTP/ping/HTTP/SSH──► ROUTER (input: liczone)        ✔ widzi model
PC2 ──────── pobieranie plików ────────► PC1 (forward/bridge)  ✘ nie widzi model
```

## 2. Czynności i ścieżki

| Czynność (`action`) | Kto | Ścieżka | Wpływa na cechy | Średnio co |
|---|---|---|---|---|
| `dns`: zapytanie o nazwę | PC1, PC2, PC3 | PC → router UDP 53 | `udp`, `conntrack` | 8 s (PC2), 12 s (Kali), 30 s (PC1) |
| `ntp`: synchronizacja czasu | PC1, PC2, PC3 | PC → router UDP 123 | `udp`, `conntrack` | 5 min |
| `ping`: 1–4 pakiety do bramy | PC1, PC2, PC3 | PC → router ICMP | `icmp` | 60 s / 90 s / 120 s |
| `webfig`: administrator otwiera stronę routera | PC2 | PC2 → router TCP 80 | `syn_new`, `conntrack` | 10 min |
| `ssh_ok`: logowanie administratora kluczem, `/system identity print` | PC2 | PC2 → router TCP 22 | `ssh_new`, `syn_new` | 15 min |
| `ssh_reject`: logowanie nieznanym kluczem („pomyłka”) | PC2 | PC2 → router TCP 22 | `ssh_new`, `syn_new`, *`ssh_fail`* (patrz 4.3) | 30 min |
| `files`: pobranie losowego pliku (12 kB – 20 MB) | PC2, PC3 | PC → PC1 TCP 8080 | **żadne** (forward), realizm | 30 s / 60 s |

Do tego dochodzą przerwy: po 2–15 min aktywności następuje 0,5–5 min ciszy (działa wtedy
tylko NTP), tak jak u prawdziwego użytkownika. Czasy są losowe (proces Poissona), więc
ruch nie jest „równy jak zegar”.

Czynności wykonywane **ręcznie** w każdej sesji (skrypt ich nie zrobi):

| Czynność | Kto | Ile razy na sesję | Cechy |
|---|---|---|---|
| logowanie przez WinBox, przejrzenie kilku okien, wylogowanie | PC2 | 2–3 | `winbox_new`, `syn_new` |
| logowanie SSH **z błędnym hasłem** (raz, potem poprawne) | PC2 | 1–2 | `ssh_new`, `ssh_fail` |
| (opcjonalnie) odnowienie DHCP: `ipconfig /renew` (Windows), `sudo dhclient -r && sudo dhclient` lub odłączenie i ponowne podłączenie Wi-Fi/kabla | PC2 | 1 | `udp` |

Ręczne czynności wpisuj w notatkach sesji, ale **nie** w `attack_log.py`, bo to nie są ataki.

## 3. Przygotowanie (raz, przed pierwszą sesją)

### 3.1 Router

Na routerze, po kopii zapasowej (`/export file=before-snn`):
```
/import file-name=router_lab_services.rsc
```
Skrypt najpierw wypisuje obecne ustawienia (zapisz je), potem włącza serwer DNS i NTP dla
LAN i dodaje lokalne nazwy `*.lab`. Adresy w pliku zmień na swoje.

Użytkownik i klucz SSH do czynności `ssh_ok` / `ssh_reject` (na PC2):
```sh
ssh-keygen -t rsa -b 4096 -f ~/.ssh/snn_admin -N ""   # klucz, który router zna
ssh-keygen -t rsa -b 4096 -f ~/.ssh/snn_bad   -N ""   # klucz, którego router NIE zna
```
(na Windows ta sama komenda w PowerShell, ścieżka `$HOME\.ssh\...`). Wgraj
`snn_admin.pub` na router (Files) i wykonaj w jego terminalu:
```
/user group add name=snn-admin-read policy=read,ssh,test
/user add name=snn-admin group=snn-admin-read password=<długie losowe hasło>
/user ssh-keys import public-key-file=snn_admin.pub user=snn-admin
```
Na koniec ustaw `SshKey` / `SshBadKey` (Windows) albo `SSH_KEY` / `SSH_BAD_KEY`
(Linux/macOS) na początku skryptu startowego. Puste wartości wyłączają SSH.

### 3.2 Komputery

| | Windows | Linux / macOS |
|---|---|---|
| Python | `winget install Python.Python.3.12` | zwykle już jest (`python3 --version`); Kali/Debian: `sudo apt install python3` |
| klient SSH (tylko PC2) | Ustawienia → Aplikacje → Funkcje opcjonalne → Klient OpenSSH | jest w systemie |
| zapora na PC1 (serwer plików) | przy pierwszym uruchomieniu zezwól Pythonowi na ruch w **sieci prywatnej** | `sudo ufw allow 8080/tcp` (jeśli ufw działa) |
| ustawienia | edytuj blok „USTAWIENIA LABU” w `lab\start_normal.ps1` | edytuj blok w `lab/start_normal.sh` |

Komputery powinny dostawać DNS i bramę z DHCP routera albo mieć je ustawione na adres
routera. Wtedy także zwykły ruch systemu (aktualizacje, przeglądarka) pyta router o nazwy.

Przed sesją sprawdź plan na sucho; to nic nie wysyła:
```
powershell -ExecutionPolicy Bypass -File lab\start_normal.ps1 -Role user -DryRun     # Windows
lab/start_normal.sh user --dry-run                                                     # Linux/macOS
```

## 4. W trakcie sesji nagraniowej

### 4.1 Kolejność

| Czas | PC1 (serwer plików) | PC2 (użytkownik) | PC3 (Kali) | PC4 (logowanie) |
|---|---|---|---|---|
| T−3 min | start `fileserver` | start `user` | start `kali` | |
| T0 | | | | start `snn_logger.py` i `attack_log.py` |
| 0–15 min | działa | działa + WinBox raz | działa | tylko obserwacja (sam ruch normalny) |
| ataki | działa | działa + ręczne czynności z p. 2 | ataki **równolegle** do `kali`* | `start` / `stop` w `attack_log.py` |
| koniec | Ctrl-C | Ctrl-C | Ctrl-C | `quit`, Ctrl-C w loggerze |

\* Normalny ruch Kali może działać przez całą sesję. Atak nakłada się wtedy na zwykłą
pracę, tak jak w rzeczywistości. Jeśli Kali generuje ruch sam, trzeba to robić w każdej
sesji tak samo.

Komendy:

| Rola | Windows | Linux / macOS |
|---|---|---|
| PC1 | `powershell -ExecutionPolicy Bypass -File lab\start_normal.ps1 -Role fileserver` | `lab/start_normal.sh fileserver` |
| PC2 | `powershell -ExecutionPolicy Bypass -File lab\start_normal.ps1 -Role user` | `lab/start_normal.sh user` |
| PC3 | (Kali to Linux) | `lab/start_normal.sh kali` |

### 4.2 Zasady, żeby dane były porównywalne

- **Te same ustawienia w każdej sesji** (profile, częstotliwości, konfiguracja routera z 3.1).
  Zmiana częstotliwości zmienia definicję „normalności” dla modelu. Jeśli trzeba coś
  zmienić, zapisz to i nagraj nowe sesje.
- Nie wyłączaj skryptów w trakcie sesji. Jeśli któryś padnie, uruchom go ponownie i dopisz
  uwagę w notatkach.
- Ataki dotyczą tylko routera. Skrypty normalnego ruchu nie robią niczego, co przypomina
  atak: odrzucone logowanie zdarza się średnio raz na 30 min.

### 4.3 Do sprawdzenia na CHR

- Czy RouterOS 7.10 zapisuje w logu „login failure … via ssh” także przy **odrzuconym
  kluczu** (`ssh_reject`)? Jeśli nie, `ssh_reject` wpływa tylko na `ssh_new`, a „trudne
  przypadki” dla `ssh_fail` dają wyłącznie ręczne logowania z błędnym hasłem (p. 2).
- Nazwy właściwości `/system ntp server` w 7.10 (`router_lab_services.rsc`).

## 5. Pliki z sesji

Każdy komputer zapisuje swoje czynności w `lab/logs/normal_<rola>_<komputer>_<czas>.csv`:
```
ts_iso,profile,action,target,result
2026-12-15T10:03:12+01:00,user,dns,files.lab,reply
2026-12-15T10:03:40+01:00,user,files,raport.pdf,450000 B
```
Po sesji skopiuj je razem z danymi z PC4 (np. do `data/normal/<sesja>/`). Nie są potrzebne
do treningu, ale przy fałszywym alarmie pokazują, co w tej chwili działo się w sieci (np.
„o 10:41 PC2 pobrał 20 MB i zalogował się przez SSH”). Katalogi `lab/logs/` i `lab/files/`
są w `.gitignore`.
