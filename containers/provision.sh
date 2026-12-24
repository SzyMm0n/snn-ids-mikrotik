#!/usr/bin/env bash
# Uruchamiany WEWNĄTRZ kontenera przez install.sh: provision.sh ROLA ROUTER REPO REF  (ROLA: logger, dom, biuro)
set -euo pipefail
ROLE=$1 ROUTER=$2 REPO=$3 REF=$4
export DEBIAN_FRONTEND=noninteractive
PKGS=(git ca-certificates python3 iputils-ping)
if [ "$ROLE" = logger ]; then PKGS+=(python3-venv chrony); else PKGS+=(openssh-client sshpass); fi
apt-get update -q
apt-get install -y -q --no-install-recommends "${PKGS[@]}"

# w VLAN 88 nie ma internetu: automatyczne aktualizacje tylko śmieciłyby zapytaniami DNS
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true

id snn >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/snn snn
git clone -q --depth 1 --branch "$REF" "$REPO" /opt/snn
git -C /opt/snn log -1 --format='%H %cI' > /opt/snn/COMMIT
echo "$ROLE" > /etc/snn-role

# wspólny początek jednostki: restart po każdej awarii, bez limitu prób
unit() { # plik opis polecenie [dodatkowe linie sekcji Service]
  cat > "/etc/systemd/system/$1" <<U
[Unit]
Description=$2
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
User=snn
WorkingDirectory=/opt/snn
Environment=PYTHONUNBUFFERED=1
ExecStart=$3
Restart=always
RestartSec=10
${4:-}
[Install]
WantedBy=multi-user.target
U
}

if [ "$ROLE" = logger ]; then
  python3 -m venv /opt/venv
  /opt/venv/bin/pip install -q librouteros==4.2.2 pyyaml
  install -d -o snn -g snn /var/lib/snn/raw /var/lib/snn/attacks

  # Jedna sesja na dobę: podział trening/walidacja w repo działa po sesjach.
  cat > /usr/local/bin/snn-logger-start <<S
#!/bin/sh
exec /opt/venv/bin/python /opt/snn/snn_logger.py --host $ROUTER \\
  --session "\$(date +%F)_dom" --out-dir /var/lib/snn/raw
S
  chmod 755 /usr/local/bin/snn-logger-start
  unit snn-logger.service "SNN-IDS logger (liczniki + syslog UDP 5514)" \
    /usr/local/bin/snn-logger-start "EnvironmentFile=/etc/snn.env"
  unit snn-alerts.service "SNN-IDS odbiornik alertów (UDP 5515)" \
    "/opt/venv/bin/python -m snn_ids.alert_listener" "Environment=PYTHONPATH=/opt/snn/src
StandardOutput=append:/var/lib/snn/alerts.log"

  cat > /etc/systemd/system/snn-newday.service <<'U'
[Unit]
Description=SNN-IDS: nowa sesja o północy
[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl restart snn-logger.service
U
  cat > /etc/systemd/system/snn-newday.timer <<'U'
[Unit]
Description=SNN-IDS: nowa sesja o północy
[Timer]
OnCalendar=*-*-* 00:00:00
AccuracySec=1s
[Install]
WantedBy=timers.target
U

  # Serwer czasu dla VLAN 88. Kontener ma ten sam zegar co Legion, więc chronyd z -x
  # tylko go podaje dalej i nigdy nie przestawia.
  cat > /etc/snn-chrony.conf <<'C'
local stratum 8
allow 192.168.88.0/24
pidfile /run/snn-chronyd.pid
cmdport 0
C
  cat > /etc/systemd/system/snn-ntp.service <<'U'
[Unit]
Description=SNN-IDS serwer czasu NTP dla VLAN 88
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/sbin/chronyd -d -x -f /etc/snn-chrony.conf
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
U
  systemctl disable --now chrony.service 2>/dev/null || true
  systemctl mask chrony.service
  UNITS=(snn-logger.service snn-alerts.service snn-newday.timer snn-ntp.service)
else
  unit snn-traffic.service "SNN-IDS normalny ruch ($ROLE)" \
    "/usr/bin/python3 /usr/local/bin/home_traffic.py --profile $ROLE --router $ROUTER --log /var/lib/snn/normal_$ROLE.csv" \
    "EnvironmentFile=/etc/snn.env"
  UNITS=(snn-traffic.service)
fi
systemctl daemon-reload
systemctl enable "${UNITS[@]}"     # wystartują po przełączeniu do VLAN 88
