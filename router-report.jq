# Преобразование TSV Lite в отчёт агента. RTT DNS и TTL неизвестны.
def parse_rows:
  split("\n") | map(sub("\r$";"")) |
  if .[0] != "Group\tDNS\tProvider\tType\tStatus\tIPs" then error("TSV header") else .[1:] end |
  reduce .[] as $line ({dns:[],ping:[],section:"dns"};
    if $line=="" then .
    elif $line=="IP\tPing\tLoss" then if .section=="ping" then error("duplicate ICMP section") else .section="ping" end
    elif .section=="dns" then .dns += [$line|split("\t")]
    else .ping += [$line|split("\t")] end);
($tsv|parse_rows) as $r |
if ($r.dns|length)<1 or ($r.dns|length)>400 or ($r.ping|length)>1600 then error("TSV size") else . end |
[$r.dns[] | . as $row |
 if length!=6 or (.[3]!="A" and .[3]!="AAAA") or (["OK","TIMEOUT","NXDOMAIN","SERVFAIL","REFUSED","NO_RECORDS","ERROR"]|index($row[4]))==null then error("TSV row") else . end |
 (if .[5]=="-" then [] else .[5]|split(",") end) as $ips |
 if (($ips|length)>0) != (.[4]=="OK") then error("TSV status") else . end |
 {Group:.[0],DNS:.[1],Provider:.[2],Type:.[3],Status:.[4],Records:(reduce $ips[] as $ip ({};.[$ip]=null)),Transport:"RouterLite",ActualTransport:"UNKNOWN",DNS_ms:null,ResolverPort:53,Error:"",CNAME:[],AD:null,Attempts:null}] as $rows |
([$rows[].Records|keys[]]|unique) as $addresses |
if ($r.ping|any(length!=3)) or ([$r.ping[][0]]|length)!=([$r.ping[][0]]|unique|length) or ([$r.ping[][0]]-$addresses|length)>0 then error("ambiguous ICMP rows") else . end |
if ([$rows[]|[.DNS,.Type]]|length)!=([$rows[]|[.DNS,.Type]]|unique|length) then error("duplicate DNS rows") else . end |
{ id:$id,agent:$agent,profile:$profile,report:{Summary:{Domain:$domain,Queries:($rows|length),Successful:([$rows[]|select(.Status=="OK")]|length),UniqueIPs:($addresses|length),Version:"RouterLite",Source:"router-agent"},Queries:$rows,UniqueIPs:[$addresses[] as $ip | ([$r.ping[]|select(.[0]==$ip)]|first) as $p | {IP:$ip,Ping:($p[1]//"SKIP"),Loss_pct:(if $p[2]==null or $p[2]=="-" then null else ($p[2]|sub("%$";"")|tonumber) end),RTT_ms:null}],Note:"Транспорт nslookup, TTL и DNS RTT неизвестны; received — время доставки."}}
