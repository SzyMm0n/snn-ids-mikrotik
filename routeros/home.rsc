# SNN-IDS w domu: dodatki do counters.rsc. Najpierw kopia i counters.rsc, potem ten plik:
#   /system backup save name=before-snn-home
#   /import file-name=counters.rsc
#   /import file-name=home.rsc
# Cofnięcie wszystkiego:  /system backup load name=before-snn-home
{
  # konto tylko do odczytu; wyłączone, dopóki nie ustawisz hasła (install.sh wypisuje polecenie)
  :if ([:len [/user group find where name="snn-read"]] = 0) do={
    /user group add name=snn-read policy=read,api
  }
  :if ([:len [/user find where name="snn-logger"]] = 0) do={
    /user add name=snn-logger group=snn-read disabled=yes address=192.168.88.250/32
  }
  # konto, na które użytkownicy z kontenerów czasem się logują przez SSH; tylko odczyt
  :if ([:len [/user group find where name="snn-ssh"]] = 0) do={
    /user group add name=snn-ssh policy=read,ssh
  }
  :if ([:len [/user find where name="snn-gosc"]] = 0) do={
    /user add name=snn-gosc group=snn-ssh disabled=yes address=192.168.88.0/24
  }
  /ip service set [find where name="api"] disabled=no address=192.168.88.250/32

  # DHCP rozdaje tylko .100-.199, żeby nie wydać stałych adresów: Legiona (.5), Kali (.40) i loggera (.250)
  :foreach p in=[/ip pool find where ranges~"192.168.88."] do={
    /ip pool set $p ranges=192.168.88.100-192.168.88.199
  }

  # stałe dzierżawy: kontenery biorą adres z DHCP, ale zawsze ten sam (MAC z settings.conf)
  /ip dhcp-server lease remove [find where mac-address="BC:24:11:88:00:21" or mac-address="BC:24:11:88:00:22"]
  /ip dhcp-server lease add mac-address=BC:24:11:88:00:21 address=192.168.88.21 comment="snn-user1"
  /ip dhcp-server lease add mac-address=BC:24:11:88:00:22 address=192.168.88.22 comment="snn-user2"

  # krótka dzierżawa: kontenery odnawiają adres mniej więcej co 15 minut
  /ip dhcp-server set [find] lease-time=30m

  # DNS bez internetu: router sam odpowiada na nazwy, o które pyta generator
  # (lista DNS_NAMES w services/normal_traffic.py). Nikt się z tymi adresami nie łączy;
  # 192.0.2.x to zakres zarezerwowany do przykładów.
  /ip dns set allow-remote-requests=yes
  /ip dns static remove [find where comment="snn-dns"]
  /ip dns static add name=router.lab address=192.168.88.1 comment="snn-dns"
  /ip dns static add name=files.lab address=192.0.2.12 comment="snn-dns"
  /ip dns static add name=time.lab address=192.168.88.250 comment="snn-dns"
  /ip dns static add name=printer.lab address=192.0.2.10 comment="snn-dns"
  /ip dns static add name=intranet.lab address=192.0.2.11 comment="snn-dns"
  /ip dns static add name=updates.example.com address=192.0.2.20 comment="snn-dns"
  /ip dns static add name=www.example.org address=192.0.2.21 comment="snn-dns"
  /ip dns static add name=mail.example.net address=192.0.2.22 comment="snn-dns"

  # czas z kontenera snn-logger, czyli z zegara Legiona
  /system clock set time-zone-autodetect=no time-zone-name=Europe/Warsaw
  /system ntp client set enabled=yes servers=192.168.88.250
  :log info "snn: konfiguracja domowa gotowa"
}
