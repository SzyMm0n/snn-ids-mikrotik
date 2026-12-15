# Ruch normalny w laboratorium

Model ma odróżnić atak od zwykłej pracy sieci. Dlatego w każdym nagraniu musi być też
**zwykły ruch**: taki sam w każdej sesji. Robią go skrypty z tego katalogu.

| Plik | Do czego |
|---|---|
| `normal_traffic.py` | sam generator (wystarczy Python, bez dodatkowych pakietów) |
| `start_normal.ps1` | uruchamianie na Windows |
| `start_normal.sh` | uruchamianie na Linux / macOS |

Router nie wymaga **żadnej** konfiguracji: bez kluczy SSH, bez dodatkowych użytkowników.

## 1. Co robią skrypty

| Czynność | Kto | Dokąd | Mniej więcej co |
|---|---|---|---|
| zapytanie DNS | PC1, PC2, PC3 | router | 8–30 s |
| ping bramy | PC1, PC2, PC3 | router | 1–2 min |
| otwarcie strony routera (WebFig) | PC2 | router | 10 min |
| pobranie pliku | PC2, PC3 | serwer plików na PC1 | 30–60 s |

Czasy są losowe, a co kilka minut jest przerwa, jak u prawdziwego użytkownika.

Model widzi tylko ruch **do routera** (DNS, ping, WebFig). Pobieranie plików z PC1
przechodzi przez router, ale model go nie widzi. Jest po to, żeby sieć wyglądała jak
prawdziwa. Zapytanie DNS bez odpowiedzi też jest w porządku: to nadal ruch do routera.

## 2. Co robicie ręcznie (PC2, w każdej sesji)

- 2–3 razy: zaloguj się przez **WinBox** (przez IP), przejrzyj kilka okien, wyloguj się.
- 1–2 razy: zaloguj się przez **SSH z błędnym hasłem**, a potem poprawnie.

Takie pojedyncze pomyłki to **nie atak**. Model ma się nauczyć, że to normalne. Nie wpisuj
ich w `attack_log.py`.

## 3. Przygotowanie (raz, przed zajęciami)

1. Zainstaluj Pythona.
   Windows: `winget install Python.Python.3.12`. Linux: zwykle już jest (`python3 --version`).
2. Otwórz skrypt startowy i sprawdź blok „USTAWIENIA LABU”: adres routera (`192.168.88.1`)
   i adres serwera plików (PC1).
3. Tylko PC1 (serwer plików): zezwól na ruch przychodzący na port **8080**.
   Windows: przy pierwszym uruchomieniu zezwól Pythonowi w sieci prywatnej.
   Linux: `sudo ufw allow 8080/tcp`.
4. Tylko PC2: klient SSH (Windows: Ustawienia → Aplikacje → Funkcje opcjonalne → Klient
   OpenSSH; Linux ma go w systemie).
5. Próba na sucho (nic nie wysyła, tylko wypisuje plan):
   ```
   lab/start_normal.sh user --dry-run                                                  # Linux/macOS
   powershell -ExecutionPolicy Bypass -File lab\start_normal.ps1 -Role user -DryRun  # Windows
   ```

## 4. W czasie sesji

Uruchom skrypt **3 minuty przed loggerem** i nie wyłączaj go do końca sesji:

| Komputer | Linux / macOS | Windows |
|---|---|---|
| PC1 | `lab/start_normal.sh fileserver` | `powershell -ExecutionPolicy Bypass -File lab\start_normal.ps1 -Role fileserver` |
| PC2 | `lab/start_normal.sh user` | `powershell -ExecutionPolicy Bypass -File lab\start_normal.ps1 -Role user` |
| PC3 (Kali) | `lab/start_normal.sh kali` | – |

Na Kali skrypt może działać także w czasie ataków: atak nakłada się wtedy na zwykłą
pracę, jak w rzeczywistości.

Zatrzymanie: Ctrl-C.

Zasady:
- **W każdej sesji te same ustawienia.** Inne częstotliwości to dla modelu inna
  „normalność”. Jeśli coś zmieniacie, zapiszcie to.
- Jeśli skrypt padnie, uruchom go ponownie i zanotuj godzinę.

## 5. Co zostaje po sesji

Każdy komputer zapisuje, co robił, w `lab/logs/normal_<rola>_<komputer>_<czas>.csv`.
Do treningu nie jest potrzebny, ale przy fałszywym alarmie pokazuje, co się wtedy działo
(np. „o 10:41 PC2 otworzył WebFig”). Skopiuj go razem z danymi z PC4. Katalogi
`lab/logs/` i `lab/files/` nie trafiają do gita.
