#!/usr/bin/env bash
# Stawia trzy kontenery LXC do zbierania danych SNN-IDS. Uruchom jako root na Legionie:
#   home/containers/install.sh
# Kontenery dostają na chwilę adres z sieci domowej (DHCP), żeby pobrać pakiety i repo,
# a potem są przełączane na stałe do samego VLAN-u 88. Sieci hosta skrypt nie zmienia.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=settings.conf
. ./settings.conf
die() { echo "BŁĄD: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "uruchom jako root"
command -v pct >/dev/null || die "to nie jest host Proxmox (brak pct)"
[ "$(cat "/sys/class/net/$BRIDGE/bridge/vlan_filtering" 2>/dev/null)" = 1 ] || die \
"$BRIDGE nie obsługuje VLAN-ów. W GUI: Legion > System > Network > $BRIDGE > zaznacz
'VLAN aware' > Apply Configuration, potem uruchom skrypt jeszcze raz."
for id in "$CT_LOGGER" "$CT_USER1" "$CT_USER2"; do
  if pct status "$id" >/dev/null 2>&1 || qm status "$id" >/dev/null 2>&1; then
    die "numer $id jest już zajęty (zmień go w settings.conf albo usuń stary kontener)"
  fi
done
pvesm status --storage "$STORAGE" >/dev/null || die "nie ma magazynu $STORAGE (settings.conf)"

if chronyc tracking 2>/dev/null | grep -q 'Leap status *: Normal'; then
  echo "Zegar Legiona: zsynchronizowany."
else
  die "zegar Legiona nie jest zsynchronizowany. Sprawdź: chronyc tracking; systemctl status chrony"
fi

NTFY_URL=""
read -rp "Wysyłać alerty na telefon przez ntfy.sh? [t/N] " a || a=n
if [[ "$a" = [tTyY]* ]]; then
  NTFY_URL="https://ntfy.sh/snn-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
fi

echo "== Szablon Debiana 13"
pveam update >/dev/null
TPL=$(pveam available --section system | awk '$2 ~ /^debian-13-standard_.*_amd64/ {print $2}' | sort -V | tail -1)
[ -n "$TPL" ] || die "brak szablonu debian-13-standard"
if ! pveam list "$TEMPLATE_STORAGE" | grep -q "$TPL"; then
  pveam download "$TEMPLATE_STORAGE" "$TPL"
fi

PASS=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
SSH_PASS=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')

make_ct() { # id nazwa adres(ip=...) rola pamięć zmienna=hasło
  local id=$1 name=$2 ip=$3 role=$4 mem=$5 secret=$6
  echo "== $name ($id): tworzenie"
  pct create "$id" "$TEMPLATE_STORAGE:vztmpl/$TPL" --hostname "$name" --unprivileged 1 \
    --features nesting=1 --cores 1 --memory "$mem" --swap 256 --rootfs "$STORAGE:4" \
    --timezone Europe/Warsaw --onboot 1 --net0 "name=eth0,bridge=$BRIDGE,ip=dhcp"
  pct start "$id"
  echo "== $name: czekam na internet"
  local ok=0
  for _ in $(seq 30); do
    if pct exec "$id" -- getent hosts deb.debian.org >/dev/null 2>&1; then ok=1; break; fi
    sleep 2
  done
  [ $ok = 1 ] || die "$name nie ma internetu przez sieć domową (DHCP na $BRIDGE bez tagu)"
  pct push "$id" provision.sh /root/provision.sh --perms 755
  pct push "$id" ../monitoring/snn-health /usr/local/bin/snn-health --perms 755
  pct push "$id" ../services/home_traffic.py /usr/local/bin/home_traffic.py --perms 755
  ( umask 077; echo "$secret" > /root/.snn-env )
  pct push "$id" /root/.snn-env /etc/snn.env --perms 600
  rm -f /root/.snn-env
  pct exec "$id" -- /root/provision.sh "$role" "$ROUTER" "$REPO" "$REPO_REF"
  echo "== $name: przełączam na VLAN $VLAN"
  pct shutdown "$id" --timeout 60
  pct set "$id" --nameserver "$ROUTER" \
    --net0 "name=eth0,bridge=$BRIDGE,tag=$VLAN,$ip"
  pct start "$id"
}
make_ct "$CT_LOGGER" snn-logger "ip=$IP_LOGGER/24,gw=$ROUTER" logger 512 "SNN_PASSWORD=$PASS"
make_ct "$CT_USER1"  snn-user1  "ip=dhcp,hwaddr=$MAC_USER1" dom   256 "SNN_SSH_PASSWORD=$SSH_PASS"
make_ct "$CT_USER2"  snn-user2  "ip=dhcp,hwaddr=$MAC_USER2" biuro 256 "SNN_SSH_PASSWORD=$SSH_PASS"

echo "== Nadzór na Legionie"
install -m 755 ../monitoring/snn-watch /usr/local/bin/snn-watch
( umask 077; cat > /etc/snn-watch.conf <<C
CT_LOGGER=$CT_LOGGER
CT_USER1=$CT_USER1
CT_USER2=$CT_USER2
NTFY_URL=$NTFY_URL
C
)
cat > /etc/systemd/system/snn-watch.service <<'U'
[Unit]
Description=SNN-IDS: kontrola zbierania danych
[Service]
Type=oneshot
ExecStart=/usr/local/bin/snn-watch check
U
cat > /etc/systemd/system/snn-watch.timer <<'U'
[Unit]
Description=SNN-IDS: kontrola co 5 minut
[Timer]
OnBootSec=5min
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
U
cat > /etc/systemd/system/snn-daily.service <<'U'
[Unit]
Description=SNN-IDS: raport dzienny
[Service]
Type=oneshot
ExecStart=/usr/local/bin/snn-watch daily
U
cat > /etc/systemd/system/snn-daily.timer <<'U'
[Unit]
Description=SNN-IDS: raport dzienny o 8:00
[Timer]
OnCalendar=*-*-* 08:00:00
[Install]
WantedBy=timers.target
U
systemctl daemon-reload
systemctl enable --now snn-watch.timer snn-daily.timer

cat <<T

GOTOWE. Kontenery działają w VLAN $VLAN.

Teraz router (home/README.md, krok 3). Hasła do dwóch kont, wklej w terminalu MikroTika
PO zaimportowaniu home.rsc:

  /user set [find name="snn-logger"] password=$PASS disabled=no
  /user set [find name="snn-gosc"] password=$SSH_PASS disabled=no

T
[ -z "$NTFY_URL" ] || echo "Alerty: w aplikacji ntfy zasubskrybuj adres  $NTFY_URL"
echo "Kontrola w każdej chwili:  snn-watch status"
