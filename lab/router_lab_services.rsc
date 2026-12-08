# SNN-IDS lab: router services used by the NORMAL traffic (hand-written, not generated).
# Run ONCE, before the first data session, and keep the same settings for every later
# session and for the deployment: they define what "normal" looks like to the model.
#   /import file-name=router_lab_services.rsc
#
# Changes global settings (DNS server for the LAN, NTP server), so first write down the
# current values printed below. To undo them (values shown are the RouterOS defaults):
#   /ip dns set allow-remote-requests=no
#   /system ntp server set enabled=no
# The static DNS names (comment snn-lab) are removed by routeros/uninstall.rsc.
# VERIFY ON CHR: property names of /system ntp server on 7.10.

:put "--- current values (write them down) ---"
:put ("dns allow-remote-requests=" . [/ip dns get allow-remote-requests])
:put ("ntp server enabled=" . [/system ntp server get enabled])

# 1) router answers DNS queries from the LAN (lab/normal_traffic.py: action dns)
/ip dns set allow-remote-requests=yes

# 2) a few local names so lookups get real answers without internet (idempotent)
/ip dns static remove [find where comment="snn-lab"]
/ip dns static add name=router.lab   address=192.168.88.1  comment="snn-lab"
/ip dns static add name=files.lab    address=192.168.88.20 comment="snn-lab"
/ip dns static add name=intranet.lab address=192.168.88.20 comment="snn-lab"

# 3) router answers NTP (action ntp)
/system ntp server set enabled=yes

# 4) WebFig (action webfig) uses the default www service on TCP 80: check it is enabled
:put ("www service disabled=" . [/ip service get [find name="www"] disabled])

:put "--- done. SSH user for actions ssh_ok / ssh_reject: create by hand, see lab/NORMAL_TRAFFIC.md ---"
