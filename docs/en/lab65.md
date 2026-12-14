# Extended laboratory — 6.5

[Русский](../ru/lab65.md) · [README](../../README.en.md)

Four actions are available in the primary TUI under Results and settings; Ctrl+P searches the menu. Dialogs explain inputs. Tables appear in the workspace with unified mouse/keyboard focus. F8 cancels DNS/MTU between probes and delivery between reports. Loopback performs two bounded TCP connections. Laboratory DNS/MTU/loopback results do not alter the main A/AAAA report or enter history. CLI prints JSON after the banner.

## DNS record types

A, AAAA, MX, TXT, NS, SOA, PTR, HTTPS, SVCB, CNAME, CAA and SRV. Select one resolver and one transport. PTR accepts an IPv4/IPv6 address or full reverse DNS name. DoH/DoT require catalogue endpoints. TTL and RDATA are displayed; CNAME chains are followed within the response. HTTPS/SVCB records are not HTTPS service checks. AD is not local DNSSEC validation.

```powershell
.\check-dns.ps1 -Records 'MX,TXT,NS,SOA,HTTPS' -RecordName example.com -LabResolver 1.1.1.1 -LabTransport DoH
.\check-dns.ps1 -Records PTR -RecordName 8.8.8.8
```

```bash
./check-dns.sh --records MX,TXT,NS,SOA,HTTPS --record-name example.com --lab-resolver 1.1.1.1 --lab-transport DoH
./check-dns.sh --records PTR --record-name 8.8.8.8
```

## IPv4 MTU

Probe an authorized IPv4 endpoint that responds to ICMP. One DF Echo Request per payload; 32 bytes is always added as a baseline. Default payloads: 32,1200,1372,1400,1452,1472. Packet size is payload + 28 bytes for IPv4 without options. Successful probes provide an observed lower bound, not exact PMTU. Explicit fragmentation errors are distinguished from NO_REPLY. OS errors include diagnostic details. Interface binding and IPv6 PMTUD are unsupported. Linux needs iputils-ping with -M do support.

```powershell
.\check-dns.ps1 -MtuIP 192.168.1.1 -MtuSizes '32,1200,1372,1452,1472'
```

```bash
./check-dns.sh --mtu-ip 192.168.1.1 --mtu-sizes 32,1200,1372,1452,1472
```

## NAT Loopback

Run inside the LAN against your own service. Provide the RFC1918 LAN IPv4, actual public WAN IPv4 and same TCP port on both sides. BOTH_OPEN indicates successful TCP connections, not service identity. POSSIBLE_LOOPBACK_ISSUE indicates LAN open and WAN not open from LAN; INCONCLUSIVE covers other cases. Test the WAN from an independent external network to distinguish hairpin NAT, port forwarding, firewall, CGNAT and routing problems.

```powershell
.\check-dns.ps1 -LoopbackLAN 192.168.1.10 -LoopbackWAN $WanIPv4 -LoopbackPort 443
```

```bash
./check-dns.sh --loopback-lan 192.168.1.10 --loopback-wan "$WAN_IPV4" --loopback-port 443
```

## Durable agent delivery

When CollectorURL is configured, a run and its outbox record are inserted in a single SQLite transaction. Each normal cycle attempts up to three due deliveries for the current collector and agent; failures back off from five seconds up to an hour. Retries use the original UUID, profile and report. An entry is removed only after a matching UUID and `stored` acknowledgement. The existing server is idempotent. Tokens come from `DNS_CHECKER_AGENT_TOKEN`, never from the queue. Changing the destination or agent does not reroute queued reports. No background delivery runs when the program is stopped. Pre-6.5 runs are not automatically queued.

```powershell
.\check-dns.ps1 -OutboxStatus
.\check-dns.ps1 -RetryOutbox -AgentName Home-PC -Collector 'https://collector.example:8765'
```

```bash
./check-dns.sh --outbox-status
./check-dns.sh --retry-outbox --agent-name Home-PC --collector https://collector.example:8765
```

Manual retry attempts up to ten records, skipping active leases. Exit 1 for failed attempted deliveries, 2 for configuration error, 0 otherwise (records for other destinations may remain). Prometheus exposes `dns_checker_outbox_pending`. Pending runs are protected from RetentionDays pruning. A prolonged outage may grow the database; monitor free disk space. No UI to discard or migrate a queue yet. `--no-save` disables enqueueing and manual delivery.

## Configuration

`LabResolver` (SYSTEM), `LabTransport` (Auto), `LabMTUSizes` (array) can be overridden locally or by CLI. Laboratory actions are explicit. Router Lite does not implement the four new features.

References: [dnspython](https://dnspython.readthedocs.io/en/stable/message.html), [iputils ping](https://www.man7.org/linux/man-pages/man8/ping.8.html), [RFC 5382](https://datatracker.ietf.org/doc/rfc5382/).
