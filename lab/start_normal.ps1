<#
  Normalny ruch w labie SNN-IDS - uruchamianie na Windows (PowerShell 5.1+ / 7+).

  Uzycie (z katalogu repozytorium):
    powershell -ExecutionPolicy Bypass -File lab\start_normal.ps1 -Role user
    powershell -ExecutionPolicy Bypass -File lab\start_normal.ps1 -Role fileserver
    powershell -ExecutionPolicy Bypass -File lab\start_normal.ps1 -Role user -DryRun

  Role: fileserver (PC1), user (PC2), kali (PC3 w fazie "normalnej").
  Wymaga Pythona 3.8+ (python.org lub: winget install Python.Python.3.12).
  Zatrzymanie: Ctrl-C. Log czynnosci: lab\logs\normal_<rola>_<komputer>_<czas>.csv
  Opis czynnosci i sciezek: lab\NORMAL_TRAFFIC.md
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet("fileserver", "user", "kali")][string]$Role,
    [switch]$DryRun
)

# ---- USTAWIENIA LABU (edytuj) -------------------------------------------------
$Router     = "192.168.88.1"                 # brama = MikroTik
$FileServer = "http://192.168.88.20:8080"    # PC1 (lab\normal_traffic.py serve)
$SshKey     = ""    # np. "$HOME\.ssh\snn_admin"  (klucz dodany na routerze; puste = bez SSH)
$SshBadKey  = ""    # np. "$HOME\.ssh\snn_bad"    (klucz NIE dodany; puste = bez odrzuconych logowan)
# -------------------------------------------------------------------------------

$ErrorActionPreference = "Stop"
$Here   = Split-Path -Parent $MyInvocation.MyCommand.Path
$Script = Join-Path $Here "normal_traffic.py"

if (Get-Command py -ErrorAction SilentlyContinue)          { $Py = "py";      $PyArgs = @("-3") }
elseif (Get-Command python -ErrorAction SilentlyContinue)  { $Py = "python";  $PyArgs = @() }
else { throw "Nie znaleziono Pythona. Zainstaluj: winget install Python.Python.3.12" }

if (($SshKey -or $SshBadKey) -and -not (Get-Command ssh -ErrorAction SilentlyContinue)) {
    throw "Brak klienta ssh. Ustawienia > Aplikacje > Funkcje opcjonalne > Klient OpenSSH"
}

$Logs = Join-Path $Here "logs"
New-Item -ItemType Directory -Force -Path $Logs | Out-Null
$Log = Join-Path $Logs ("normal_{0}_{1}_{2}.csv" -f $Role, $env:COMPUTERNAME, (Get-Date -Format "yyyyMMdd_HHmmss"))

$RunArgs = $PyArgs + @($Script, "run", "--profile", $Role, "--router", $Router, "--log", $Log, "-v")
if ($Role -ne "fileserver") { $RunArgs += @("--fileserver", $FileServer) }
if ($SshKey)    { $RunArgs += @("--ssh-key", $SshKey) }
if ($SshBadKey) { $RunArgs += @("--ssh-bad-key", $SshBadKey) }
if ($DryRun)    { $RunArgs += @("--dry-run") }

$Server = $null
if ($Role -eq "fileserver" -and -not $DryRun) {
    # serwer plikow na :8080 w tle (Zapora Windows: zezwol Pythonowi na ruch przychodzacy)
    $ServeArgs = $PyArgs + @("`"$Script`"", "serve", "--dir", "`"$(Join-Path $Here 'files')`"")
    $Server = Start-Process -FilePath $Py -ArgumentList $ServeArgs -PassThru -NoNewWindow
    Write-Host "serwer plikow uruchomiony (PID $($Server.Id))"
}

try {
    & $Py @RunArgs
}
finally {
    if ($Server) { Stop-Process -Id $Server.Id -ErrorAction SilentlyContinue }
}
