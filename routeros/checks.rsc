# Small checks for CHR 7.10 (hand-written, not generated). Run:  /import file-name=checks.rsc
# and copy the answers into config.yaml (remove the "VERIFY ON CHR" notes there).

:put "--- 1) right shift on a negative number (the design never relies on it) ---"
:put ("-7 >> 1 = " . (-7 >> 1))
:put ("7 >> 1 = " . (7 >> 1) . "   (expect 3)")

:put "--- 2) connection tracking properties: which one is the entry count? ---"
:put [/ip firewall connection tracking get]
:put ("connections now: " . [:len [/ip firewall connection find]])

:put "--- 3) SSH login failure log text (do one wrong ssh login first) ---"
:foreach i in=[/log find where message~"login failure"] do={
  :put ([/log get $i topics] . " | " . [/log get $i message])
}

:put "--- 4) global function with an array argument ---"
:global snnCheckF do={ :return (($raw->0) + ($raw->1)) }
:put ("expect 5: " . [$snnCheckF raw={2;3}])
/system script environment remove [find where name="snnCheckF"]

:put "--- 5) :timestamp (if this line errors, set routeros.has_timestamp: false) ---"
:put [:timestamp]
