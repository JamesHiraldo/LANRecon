# LANRecon Pro

LANRecon Pro is a defensive, authorized LAN asset-discovery, topology, and risk-mapping tool. It profiles the current network, builds a broadcast-domain ARP/MAC inventory, discovers private-network assets, categorizes Windows/Linux/macOS/smart devices, identifies reachable services and anonymous shares, enumerates local DNS names, and creates JSON, text, and optional interactive HTML reports.

Version 0.8.0 supports Windows and Linux, automatically shows the current public IP (with `--no-public-ip` opt-out), adds evidence-qualified offline CVE candidates and broader topology/segmentation findings, and provides separately identified Windows and Linux providers for the gated **Authorized ARP Interception Assessment**. The active adapter is single-target, time-bounded, disabled by default, and never downloads or installs its external utility.

> Use LANRecon only on networks you own or have explicit permission to assess. It does not exploit services, brute-force names or credentials, bypass authentication, or modify remote systems. Reachability and behavioral findings are indicators to validate, not proof of a vulnerability or compromise.

## Safety and consent

Nmap, passive capture, and the authorized ARP assessment have independent consent boundaries:

- Nmap never starts merely because it is installed. Interactive use asks first and defaults to no; unattended use requires `--use-nmap`.
- Passive capture never starts automatically. It requires `--live-sniff` or `--sniff-only`.
- Promiscuous mode is off unless `--sniff-promiscuous` is supplied.
- PCAP storage is off and requires both `--save-pcap PATH` and `--unsafe-store-payloads`.
- LANRecon does not perform traffic interception or ARP spoofing during normal discovery, scanning, or passive monitoring. A separately enabled Authorized ARP Interception Assessment mode may orchestrate an external ARP-spoofing utility only after explicit scope, authorization, safety, duration, and restoration requirements have been satisfied.
- `--auto`, `--live-sniff`, `--sniff-only`, `--use-nmap`, and `--inspect` never activate the ARP adapter. Standard commands do not load its implementation.
- `--sniff-only` performs local profiling and reporting but no active host discovery, service scanning, Nmap, web probing, or share enumeration.
- The selected private CIDR is the authorization boundary used to classify internal traffic.
- Existing subnet size caps and explicit Nmap options remain enforced.
- Network profiling automatically makes a bounded HTTPS request to identify the public IP. Use `--no-public-ip` when policy prohibits that external lookup; discovery continues if the lookup is unavailable.

## Installation

Clone the public repository and create an isolated Python environment:

```powershell
git clone https://github.com/JamesHiraldo/LANRecon.git
cd LANRecon
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

On Linux/macOS, use `python3 -m venv .venv` and activate with `source .venv/bin/activate`.

### Optional passive-capture support

The base install works without Scapy. Install the separate capture extra only if live monitoring is wanted:

```powershell
pip install -e ".[dev,capture]"
```

Platform prerequisites:

- Windows: install [Npcap](https://npcap.com/) and follow the local capture-permission policy. Administrator rights may be required.
- Linux: use an account with an approved packet-capture group/capability or another authorized privilege boundary.
- macOS: grant the selected process/interface the required packet-capture permission.

LANRecon reports missing Scapy, driver/capability issues, invalid interfaces, and filter errors. It never installs drivers or changes permissions, capabilities, routes, forwarding, or firewall rules automatically.

## Active inventory quick start

Interactive guided inspection:

```powershell
lanrecon-pro --auto
```

Inspect only the current workstation, without Nmap:

```powershell
lanrecon-pro --auto --scope endpoint --no-nmap
```

Discover an authorized subnet with explicit Nmap consent:

```powershell
lanrecon-pro --auto --scope subnet --use-nmap --top-ports 200 --web-check --graph
```

Include OS fingerprinting, route hops, and anonymous/guest share enumeration:

```powershell
lanrecon-pro --auto --scope subnet --use-nmap --top-ports 200 --os-detect --trace-routes --share-enum --web-check --graph
```

Inspect one private device:

```powershell
lanrecon-pro --inspect 192.168.1.25 --use-nmap --top-ports 200 --web-check
```

Use a precise port set without Nmap:

```powershell
lanrecon-pro --cidr 192.168.1.0/24 --no-nmap --ports 22,53,80,443,445,3389,5985,8080 --graph
```

## Authorized ARP Interception Assessment

This is an **active man-in-the-middle assessment**, not passive monitoring. It may redirect the selected device's traffic through the LANRecon host, expose private communications, and interrupt connectivity. Use it only on a network you own, an isolated lab, or a penetration test with explicit written authorization covering the exact target, gateway, interface, capture method, and time window.

LANRecon has two explicit external-tool providers:

- `alandau-windows` for the Windows [alandau/arpspoof](https://github.com/alandau/arpspoof) utility.
- `dsniff-linux` for the distro-installed Linux [`dsniff` arpspoof](https://manpages.debian.org/unstable/dsniff/arpspoof.8.en.html) utility.

LANRecon does not include either project, copy packet-construction code, silently substitute one provider for another, or download, compile, install, update, or automatically discover an executable. You must independently install or obtain the applicable utility, verify it, and provide its absolute path. Temporary, Downloads, attachment, UNC, and symlink locations are rejected; Linux additionally rejects a tool or parent directory writable by group or other users.

The initial implementation supports exactly one private IPv4 target and one same-link gateway. It rejects CIDRs, wildcards, broadcast/network/multicast/loopback/link-local/public/off-link/local-host addresses, multiple victims, IPv6 spoofing, and VPN/tunnel interfaces. It provides no DNS spoofing, packet modification, content injection, credential extraction, session hijacking, TLS interception, certificate installation, proxy injection, or downgrade feature.

Shared prerequisites are an exact active interface with one IPv4 address, original target and gateway mappings already visible in the local neighbor cache, a written authorization reference, and a mandatory duration of 5-900 seconds.

Provider prerequisites:

- Windows: a compatible `alandau-windows` PE executable, Npcap, and an elevated terminal. That utility handles forwarding internally, so LANRecon does not enable Windows IP forwarding.
- Linux: the distro's `dsniff` package, an absolute path such as `/usr/sbin/arpspoof`, libpcap/libnet, and root privileges. IPv4 forwarding must already be enabled under your approved change process; LANRecon checks `/proc/sys/net/ipv4/ip_forward` but never changes sysctl, firewall, routes, interfaces, DNS, or proxy state.

Start with the mandatory-safe validation workflow. It performs all preflight checks and creates an audit record, but does not start the utility, send forged ARP, enable forwarding, or change routes, firewall, interfaces, DNS, or proxy settings:

```powershell
lanrecon-pro --authorized-arp-assessment --arp-dry-run
```

Interactive use prompts for the tool path, one target, gateway, interface, duration, and authorization reference. It then shows a prominent warning, requires five separate acknowledgements, and requires the exact phrase `I HAVE EXPLICIT AUTHORIZATION`. `yes`, `y`, flags, configuration, and environment values cannot bypass that interactive phrase.

Unattended automation has no confirmation prompt, so every scope, provider, and acknowledgement must be explicit. Windows example:

```powershell
lanrecon-pro `
  --authorized-arp-assessment `
  --arp-tool-provider alandau-windows `
  --arp-tool-path "C:\SecurityTools\arpspoof.exe" `
  --arp-target 192.168.1.25 `
  --arp-gateway 192.168.1.1 `
  --arp-interface "Ethernet" `
  --arp-duration 60 `
  --arp-authorization-reference "LAB-2026-001" `
  --arp-acknowledge-disruption `
  --arp-acknowledge-sensitive-data
```

Linux example (run only in an approved lab or engagement after forwarding has been prepared separately):

```bash
sudo .venv/bin/lanrecon-pro \
  --authorized-arp-assessment \
  --arp-tool-provider dsniff-linux \
  --arp-tool-path /usr/sbin/arpspoof \
  --arp-target 192.168.1.25 \
  --arp-gateway 192.168.1.1 \
  --arp-interface eth0 \
  --arp-duration 60 \
  --arp-authorization-reference LAB-2026-001 \
  --arp-acknowledge-disruption \
  --arp-acknowledge-sensitive-data
```

LANRecon hashes and checks the executable without running it, validates PE or ELF architecture, resolves the exact platform interface, records original mappings, uses a structured argument list with `shell=False`, captures only bounded child output, prevents duplicate launches, shows a countdown, and enforces the timeout. The Linux provider uses dsniff's single-target bidirectional form with its conservative documented cleanup mode; it does not expose a free-form command surface.

Ctrl+C, timeout, interface loss, capture failure, or child failure enters the same idempotent stop path. LANRecon requests the provider's graceful interrupt (`CTRL_C_EVENT` on Windows or `SIGINT` on Linux), waits for its documented corrective-ARP shutdown, then compares locally observable mappings. It reports restoration as `attempted` unless recovery can truly be confirmed; remote ARP cache state cannot generally be proven from the assessment host. When the corrective sequence is missing, the audit says `failed` and warns that manual remediation may be required.

Minimal protected recovery state is written to `reports/.lanrecon_arp_recovery.json` before launch and updated with the child PID. Recovery-only mode verifies the recorded PID, executable path, hash, and recorded platform before sending the appropriate graceful interrupt. It never starts a spoofing process:

```powershell
lanrecon-pro --arp-restore-only
```

Optional observation still requires `--live-sniff`; the strict profile and existing redaction rules are enforced. LANRecon labels only its matching local ARP frames `AUTHORIZED_INTERCEPTION_OBSERVATION`, labels its narrow restoration window separately, and continues reporting unrelated third-party ARP anomalies. Reports never include the internal authorization reference as passive finding evidence.

Raw payload and PCAP storage remain off. A separately requested PCAP requires all of `--live-sniff`, `--save-pcap PATH`, `--unsafe-store-payloads`, and the sensitive-data acknowledgement. A PCAP can contain regulated traffic, credentials, cookies, tokens, and private content; protect it according to the engagement's evidence policy.

## Passive monitoring quick start

List interfaces without starting capture or requiring Scapy:

```powershell
lanrecon-pro --list-interfaces
```

Run a 60-second passive-only observation with a live dashboard:

```powershell
lanrecon-pro --sniff-only --interface "Wi-Fi" --live-dashboard --graph
```

Observe an explicitly authorized active assessment. Nmap still has its separate consent gate:

```powershell
lanrecon-pro --auto --scope subnet --live-sniff --interface "Ethernet" --sniff-duration 120 --no-nmap --graph
```

Use the lower-noise profile and a custom BPF filter:

```powershell
lanrecon-pro --sniff-only --interface "Ethernet" --passive-profile quiet --sniff-filter "arp or (ip and not port 443)"
```

Use `--sniff-duration 0` only for an intentional until-interrupted session. Ctrl+C requests a clean capture stop and joins analyzer workers.

## How passive monitoring works

The capture callback immediately converts each packet into a compact `PacketEvent` containing timestamp, interface, IP/MAC endpoints, ports, transport/application labels, length, TCP flags, VLAN context, direction, protocol metadata, and a hard-bounded transient sample only when a detector needs syntax. The Scapy packet is not retained in the analyzer queue.

A bounded producer/consumer pipeline feeds explicitly joined, non-daemon analysis workers. State is capped for queues, flows, recent observations, evidence per finding, findings, and packet count. Runtime metrics expose:

- packets observed, accepted, ignored, and dropped at the queue;
- current/peak queue depth;
- parser and isolated detector errors;
- bounded flow and deduplicated finding counts;
- per-detector counts and `SELF_GENERATED_SCAN_TRAFFIC` matches.

When passive monitoring accompanies active checks, LANRecon registers narrow, expiring source/destination/port/protocol descriptions of its own expected probes. Matching traffic is kept as contextual flow metadata but excluded from lateral-movement alerts.

Routine broadcast, multicast, gateway, DHCP, DNS, mDNS, SSDP, and similar discovery traffic is treated as context rather than automatic evidence of compromise.

### Traffic direction and visibility

Flows are classified as internal-to-internal, local-to-internal, internal-to-local, internal-to-external, visible external-to-internal, broadcast, multicast, link-local, or unknown. Only the explicitly selected CIDR counts as internal.

An ordinary endpoint on a switched network normally sees its own traffic plus broadcast and multicast traffic. It cannot discover every unicast flow, switch port, VLAN trunk, wireless backhaul, or physical route. Broader visibility needs an explicitly authorized switch mirror/SPAN port, tap, sensor, or capture on the endpoint of interest. Promiscuous mode alone does not defeat switch isolation.

### Passive detector coverage

LANRecon uses explainable heuristics and keeps severity independent from confidence:

- Protocol-specific cleartext credential indicators for HTTP Basic/form/query syntax, FTP, POP3, IMAP, SMTP AUTH, LDAP simple-bind markers, and Redis AUTH. Username/secret values are discarded.
- Observed use of FTP, Telnet, POP3, IMAP, LDAP, SMBv1, NetBIOS, LLMNR/NBNS, TFTP, RSH, Redis, VNC, legacy TLS record versions, and SNMPv1/v2c when version evidence is available.
- Time-windowed horizontal administrative fan-out, multi-protocol management activity, unusual smart/embedded-device administration, and administrative fan-in.
- TCP state approximations such as `syn_seen`, `syn_ack_seen`, `likely_established`, reset, repeated reset, and closed. These never claim a login succeeded.
- Passive ARP mapping changes, duplicate-IP-like conditions, one MAC announcing many addresses, gateway MAC changes, unsolicited replies in strict mode, and high reply rates.
- External DNS resolver use and high-volume long/high-entropy query labels described only as *tunneling-like*, never as proven exfiltration.
- Excessive mDNS, LLMNR, NBNS, SSDP, or WS-Discovery volume.

ARP findings explicitly account for HA gateways, DHCP reuse, proxy ARP, virtualization, NIC replacement, and gratuitous ARP. Lateral findings account for administrators, patch systems, inventory products, scanners, and other approved automation.

Each stable passive finding includes an ID, title, severity, confidence, source, first/last seen, count, endpoints/ports, transport/application, affected assets/roles, sanitized evidence, explanation, remediation, benign explanation, deduplication key, severity reasons, optional MITRE ATT&CK context, and provenance (`source_type=passive`, `evidence_type=observed_network_traffic`).

### Profiles and `lanrecon.toml`

`quiet` raises noisy discovery/lateral thresholds, `balanced` is the default, and `strict` surfaces more informational context. An optional file can tune behavior:

```toml
[passive]
profile = "balanced"
lateral_window = 120
lateral_threshold = 5
scan_threshold = 12
credential_detection = true
trusted_management_hosts = ["192.168.1.10"]
trusted_dns_servers = ["192.168.1.53"]
ignored_hosts = ["192.168.1.250"]
ignored_detectors = ["passive.discovery_activity"]
```

Load it with `--config lanrecon.toml`. Trusted management hosts can reduce compatible heuristic severity and add a downgrade reason; trust does not turn credential evidence into a clean result. CLI profile/threshold options override the file.

### PCAP and privacy boundary

Structured reports contain flow metadata and sanitized evidence. They do not serialize transient samples, raw packets, usernames, passwords, authorization values, cookies, tokens, session IDs, or full URL query strings.

A PCAP inherently may contain all of that sensitive data. Saving one therefore requires an explicit path and acknowledgement:

```powershell
lanrecon-pro --sniff-only --interface "Ethernet" --save-pcap reports\authorized-session.pcap --unsafe-store-payloads
```

The CLI prints a warning, and LANRecon attempts owner-only permissions where supported. Protect the file as sensitive evidence and apply your organization's access and retention controls.

## Colored launchers

Run the colored Windows 0.8.0 menu from the project folder:

```powershell
.\lanrecon.bat
```

On Linux, run the matching Bash launcher:

```bash
chmod +x ./lanrecon.sh
./lanrecon.sh
```

Both launchers prefer the project virtual environment and then locate a compatible system Python. They save to the project's absolute `reports/` directory even when started from another working directory; an explicit later `--output-dir PATH` overrides that default. Menu options cover guided/endpoint/subnet/device inspection, ARP/MAC mapping, advanced topology/shares, passive-only monitoring, interface listing, ARP-assessment dry run, the separately gated active run, and restoration-only recovery. No launcher choice supplies the provider, authorization phrase, or Nmap consent; the CLI prompts at the appropriate gate. Arguments also pass through directly:

```powershell
.\lanrecon.bat --auto --scope subnet --no-nmap --graph
.\lanrecon.bat --sniff-only --interface "Wi-Fi" --live-dashboard
.\lanrecon.bat --version
```

```bash
./lanrecon.sh --auto --scope subnet --no-nmap --graph
./lanrecon.sh --sniff-only --interface eth0 --live-dashboard
./lanrecon.sh --version
```

## Inventory and topology evidence

Reports can include:

- Local interface/address/netmask/gateway, DNS resolvers/search suffixes, configured IPv4 routes, MAC, and OS hint.
- Read-only local firewall state/rule summary and listening TCP ports.
- Device roles, broadcast-domain ARP/MAC inventory, and vendor evidence.
- Windows, Linux, macOS, smart/embedded, or unknown platform categories with confidence/source.
- PTR/A evidence exposed by the configured resolver for known assets. No zone transfer or hostname brute force is used.
- Nmap service/version/OS/traceroute evidence only after consent, or bounded socket reachability.
- Optional SMB/NFS enumeration with no supplied credential and no brute-force script.
- Defensive exposure findings and optional common web-surface checks.
- Structured Nmap service product/version/CPE evidence and conservative offline CVE candidates for a small curated catalog. A candidate is not proof of vulnerability: vendor backports, installed patches, architecture, and configuration require authenticated validation.
- Passive flow edges, observed application protocols, and separate passive behavioral findings.

Topology edges state their basis:

- High-confidence configured/observed: default route, DNS resolver, neighbor-cache relationship, requested traceroute hop, and visible passive traffic.
- Low-confidence inferred: subnet inventory grouping through the gateway for readable layout. This is not a physical or routed-path claim.
- Purple graph edges: observed passive flows, not physical cabling and not proof that unseen peers do not exist.

Exact physical topology needs authorized read-only infrastructure data such as LLDP, switch/controller APIs, or authenticated SNMPv3. This release intentionally does not request infrastructure credentials.

ARP does not cross routers. Routed assets may be reachable while their MAC remains `unknown` instead of guessed.

## Reports

The default `reports/` directory receives:

```text
lanrecon_report_YYYYMMDD_HHMMSS.json
lanrecon_report_YYYYMMDD_HHMMSS.txt
lanrecon_graph_YYYYMMDD_HHMMSS.html
lanrecon_arp_audit_YYYYMMDDTHHMMSSffffffZ.json
```

JSON contains structured profile, local posture, DNS, topology, assets, services, active findings, evidence/confidence, and summary counts. When capture is enabled, `passive_monitoring` adds settings/times, metrics, limitations, bounded flow aggregates, detector statistics, and sanitized deduplicated findings. Text mirrors this section. `--graph` adds searchable/filterable service, share, topology, and passive-flow context.

The separate ARP audit contains only the feature name, acknowledgement result, authorization reference, exact interface/target/gateway, duration/timestamps, termination reason, restoration status, tool path/hash, state transitions, and PCAP/payload-storage booleans. It never records tool traffic, passwords, cookies, tokens, messages, browsing history, or other captured content.

### CVE-candidate boundary

LANRecon does not run exploit scripts, a generic Nmap `vuln` script category, or an online vulnerability lookup. It correlates exact Nmap product/version fingerprints against a deliberately small offline catalog and reports the result as a candidate with confidence, observed evidence, remediation, and an authoritative reference. Current high-signal correlations include selected Portable OpenSSH, Apache HTTP Server, Samba, vsftpd, and legacy Windows RDP/SMB cases.

The catalog is not an authenticated patch inventory and is not exhaustive. Distribution packages frequently backport fixes without changing an upstream-looking banner, services can hide or falsify versions, and many CVEs require particular modules or configuration. Validate candidates with vendor package inventory, patch-management data, configuration review, and the linked advisory before treating them as findings. The catalog revision is recorded in candidate evidence.

## Important options

```text
--auto                    Profile the current LAN and choose a scope
--scope endpoint|subnet   Select local endpoint or subnet scope
--cidr CIDR               Inspect an explicit private subnet
--inspect PRIVATE_IP      Inspect one private device
--use-nmap                Explicit Nmap consent for this run
--no-nmap                 Disable Nmap and its prompt
--ports LIST              Select TCP ports/ranges
--top-ports N             Nmap top N ports after consent
--os-detect               Request Nmap OS fingerprinting
--trace-routes            Add Nmap traceroute hops
--share-enum              Explicit SMB/NFS anonymous/guest enumeration
--web-check               Check common web surfaces
--graph                   Build interactive topology HTML
--max-hosts N             Pre-scan address safety cap
--public-ip               Show public IP (default; compatibility flag)
--no-public-ip            Disable external public-IP lookup
--list-interfaces         List adapters without capture
--live-sniff              Explicitly enable passive monitoring
--interface NAME          Exact capture adapter name/description
--sniff-only              No active discovery or service scanning
--sniff-duration SEC      Bounded 60-second default; 0 until interrupted
--sniff-filter BPF        Default: "arp or ip or ip6"
--sniff-promiscuous       Explicit promiscuous mode (off by default)
--sniff-buffer-size N     Bounded analyzer queue capacity
--sniff-workers N         Analyzer workers, 1-16
--sniff-max-packets N     Hard packet count limit
--live-dashboard          Rich metrics/findings view at 4 Hz
--passive-profile P       quiet, balanced, or strict
--lateral-window SEC      Correlation window
--lateral-threshold N     Horizontal admin-destination threshold
--scan-threshold N        High-fan peer threshold
--credential-detection   Enable redacting credential indicators
--no-credential-detection
--config PATH             Optional lanrecon.toml
--save-pcap PATH          Sensitive full-packet output (off by default)
--unsafe-store-payloads   Required acknowledgement for PCAP storage
--authorized-arp-assessment
                           Enter the separate active ARP workflow
--arp-tool-provider NAME  alandau-windows or dsniff-linux
--arp-tool-path PATH      Existing verified provider executable
--arp-target IPV4         Exactly one authorized private target
--arp-gateway IPV4        Exact same-link gateway
--arp-interface NAME      Exact Linux, Windows friendly, or NPF interface
--arp-duration SEC        Mandatory finite duration, 5-900
--arp-authorization-reference TEXT
                           Written authorization ticket/reference
--arp-acknowledge-disruption
--arp-acknowledge-sensitive-data
--arp-dry-run             Validate/show plan; never starts the child
--arp-restore-only        Recovery state cleanup; never starts spoofing
```

## Passive troubleshooting

- Scapy missing: install `.[capture]`; base commands and `--list-interfaces` still work.
- Windows capture failure: verify Npcap, exact adapter name, and local capture permissions.
- Linux/macOS permission denied: use an approved capture group/capability or privilege boundary; LANRecon will not alter it.
- Linux ARP preflight failure: verify the explicit `dsniff-linux` provider, distro-managed executable path, libpcap/libnet, root privileges, exact interface, neighbor mappings, and forwarding prepared under your change policy.
- HTTPS certificate warnings: LANRecon first attempts normal certificate validation. If an internal service has an untrusted, expired, mismatched, or self-signed certificate, the bounded probe retries locally with verification disabled, suppresses only the expected library warning, and records a `TLS Configuration` risk instead of flooding the console.
- Filter rejected: retry `arp or ip or ip6`, then verify local libpcap/Npcap syntax.
- Few flows: expected on switched LANs; use an authorized mirror/SPAN/tap or endpoint sensor.
- False positives: start with `balanced`/`quiet`, document management and DNS hosts, then validate against endpoint, authentication, DHCP, DNS, switch, and firewall logs.
- Queue drops: narrow the BPF filter, cautiously increase the bounded queue, or add workers up to the cap.
- Report output failure: the project launchers use the absolute project `reports/` directory. For direct CLI use, select a writable location with `--output-dir PATH`; LANRecon reports the resolved failing path without a Python traceback.

## Development checks

```powershell
python -m pip install -e ".[dev,capture]"
python -m compileall -q lanrecon_pro
pytest -q
lanrecon-pro --help
lanrecon-pro --list-interfaces
```

Also verify a clean base install without the capture extra: help and active commands must work, while `--live-sniff` must show the optional-dependency message.

All automated ARP-adapter tests mock the utility and never emit forged packets. Any future real isolated-lab integration test must use `@pytest.mark.authorized_network_lab` and remains excluded from normal automated test commands.

The public CI matrix runs the mocked/unit suite and wheel build on current Ubuntu and Windows runners with Python 3.10 and 3.12. It never enables forwarding or performs an authorized-network-lab test.

## License

LANRecon Pro is released under the [MIT License](LICENSE).
