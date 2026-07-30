# LANRecon Pro

LANRecon Pro is a defensive, authorized LAN inventory and risk-mapping tool. It profiles the local endpoint, performs broadcast-domain ARP/MAC inventory, discovers private-network assets, categorizes Windows/Linux/macOS/smart devices, identifies reachable services and shares, enumerates local DNS names, collects evidence-labelled routing topology, reports defensive risk indicators, and generates JSON, text, and optional interactive HTML reports.

> Use only on networks you own or have explicit permission to assess. LANRecon Pro does not exploit services, brute-force names or credentials, bypass authentication, or make remote configuration changes. A reachable service is a risk indicator, not proof of a vulnerability.

## Nmap consent and scan scope

LANRecon Pro never starts Nmap merely because it is installed.

- In an interactive terminal, `--auto` asks whether to inspect only the current endpoint or the local subnet, then separately asks whether Nmap may be used. Both prompts default to the safer choice: endpoint-only and no Nmap.
- In scripts or other unattended runs, Nmap stays off unless `--use-nmap` is explicitly supplied.
- `--no-nmap` disables the Nmap prompt and uses bounded TCP socket checks.
- The address safety cap is checked before discovery begins.
- `--os-detect`, `--trace-routes`, and `--share-enum` are Nmap-only and are included in the consent prompt when requested.

## Install for development

Clone the public repository and create an isolated Python environment:

```powershell
git clone https://github.com/JamesHiraldo/LANRecon.git
cd LANRecon
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

On macOS/Linux, activate with `source .venv/bin/activate`.

## Quick start

Interactive guided inspection:

```powershell
lanrecon-pro --auto
```

Inspect the current workstation without Nmap:

```powershell
lanrecon-pro --auto --scope endpoint --no-nmap
```

Discover an authorized subnet and explicitly allow Nmap service fingerprinting:

```powershell
lanrecon-pro --auto --scope subnet --use-nmap --top-ports 200 --web-check --graph
```

Full defensive inventory with OS fingerprinting, route hops, and shares:

```powershell
lanrecon-pro --auto --scope subnet --use-nmap --top-ports 200 --os-detect --trace-routes --share-enum --web-check --graph
```

Inspect one private device in detail:

```powershell
lanrecon-pro --inspect 192.168.1.25 --use-nmap --top-ports 200 --web-check
```

Use a precise port set without Nmap:

```powershell
lanrecon-pro --cidr 192.168.1.0/24 --no-nmap --ports 22,53,80,443,445,3389,5985,8080 --graph
```

Windows users can launch the interactive 0.4.0 menu from the project folder:

```powershell
.\lanrecon.bat
```

The cyan Windows launcher checks that the project virtual environment is healthy before using it, then falls back to the Windows `py -3` launcher or `python`. Its menu includes guided inspection, endpoint-only inspection, ARP/MAC subnet mapping, advanced topology/share assessment, and individual-device inspection. Advanced menu choices still show LANRecon's Nmap consent prompt. Console reports use matching platform colors and severity colors from informational cyan through critical red.

Arguments continue to pass directly to the CLI for scripting:

```powershell
.\lanrecon.bat --auto --scope subnet --no-nmap --graph
.\lanrecon.bat --version
```

## What the advanced inventory contains

- Local interface, address, netmask, gateway, DNS resolvers, DNS search suffixes, configured IPv4 routes, MAC address, and OS hint.
- Local firewall product/profile state, summarized rule counts, and listening TCP-port inventory using read-only operating-system queries.
- Device roles such as local endpoint, gateway, and DNS server.
- ARP/MAC inventory for the directly connected broadcast domain, including vendor lookup through Nmap's local IEEE-derived OUI database when available.
- Broad platform categories—Windows, Linux, macOS, smart/embedded, or unknown—with confidence and evidence source.
- PTR/A name evidence exposed by the configured local resolver for assets already discovered.
- Nmap service/version evidence only after explicit consent; bounded socket-based reachability otherwise.
- Optional Nmap OS detection and traceroute evidence, including reported OS-match accuracy and observed route hops.
- Optional SMB/NFS share enumeration across discovered hosts. No credentials are supplied and no brute-force script is selected.
- Defensive findings for cleartext protocols, administrative surfaces, databases, remote access, container APIs, file services, and risky service combinations.
- Per-device inspection tables with identity, reachable services, evidence, severity, and remediation.
- An interactive graph with service nodes, web surfaces, risk coloring, searchable/filterable nodes, and confidence-labelled topology edges.

## Topology accuracy

Ordinary endpoint scanning cannot see physical switch ports, VLAN trunks, wireless backhaul, or every routed hop. LANRecon Pro therefore distinguishes:

- **Observed/high confidence:** operating-system default route, configured DNS resolver, and ARP/neighbor-cache relationships.
- **Observed/high confidence when requested:** Nmap traceroute hops.
- **Inferred/low confidence:** subnet inventory grouping drawn through the gateway for readability when no link-layer evidence is available; it is not presented as a routed or physical path.

This avoids turning a convenient spider graph into a false claim about physical wiring. Exact physical topology requires authenticated read-only access to managed infrastructure (for example LLDP/SNMP/controller APIs), which this release intentionally does not attempt.

## ARP and MAC inventory

Subnet discovery actively touches each authorized address. On the local broadcast domain this populates the operating-system neighbor table even when a device ignores ICMP; Nmap discovery additionally requests ARP discovery after consent. LANRecon merges both sources, filters them to the authorized CIDR, normalizes MAC addresses, and maps OUIs to vendors when the local Nmap database is present.

ARP does not cross routers. Devices behind routed networks can be discovered by IP scanning but their MAC addresses are not observable from the current endpoint; the report keeps those values as `unknown` instead of guessing.

## OS and device categorization

`--os-detect` adds bounded Nmap OS fingerprinting (`-O`, one OS try, promising targets only). Raw Nmap matches and accuracy are preserved. When an active fingerprint is unavailable, LANRecon uses lower-confidence vendor, hostname, and reachable-service heuristics and labels the source accordingly.

Nmap OS detection may require administrator/root packet-capture privileges and generally needs both open and closed-port evidence. Failure falls back to service-based categorization without claiming a definitive OS.

## Share enumeration boundary

`--share-enum` explicitly enables Nmap's `smb-enum-shares` and `nfs-showmount` scripts against discovered private targets. The SMB script is classified as intrusive because, if anonymous share listing is denied, it checks a fixed list of common share names. LANRecon supplies no username, password, or hash and does not select `smb-brute`. Results distinguish anonymous access and NFS client scope where Nmap exposes that evidence.

## Local DNS behavior

DNS inventory is on by default and limited to names for assets already in scope. It uses the system resolver and forward-confirms names when available. It does not request DNS zone transfers and does not brute-force hostnames.

## Firewall inspection boundary

LANRecon Pro can read the firewall state and listening ports of the machine on which it runs. It cannot truthfully report another workstation's firewall version or rules from an unauthenticated network scan. Remote rule inspection requires authorized credentials and a management channel; reports state this boundary explicitly.

## Reports

The default `reports/` directory receives:

```text
lanrecon_report_YYYYMMDD_HHMMSS.json
lanrecon_report_YYYYMMDD_HHMMSS.txt
lanrecon_graph_YYYYMMDD_HHMMSS.html
```

JSON contains the full structured network profile, local security posture, DNS records, topology links, assets, services, findings, evidence, confidence, and summary counts. The HTML graph is created only with `--graph`.

## Important options

```text
--auto                 Profile the current LAN and choose a scope
--scope endpoint       Inspect only this workstation
--scope subnet         Discover the current authorized subnet
--cidr CIDR            Inspect an explicit private subnet
--inspect PRIVATE_IP   Inspect one private workstation/device
--use-nmap             Explicit Nmap consent for this run
--no-nmap              Disable Nmap and its prompt
--ports LIST           Select TCP ports/ranges
--top-ports N          Use Nmap's top N ports after consent
--os-detect            Request Nmap OS fingerprinting
--trace-routes         Add Nmap traceroute hops to topology
--share-enum           Explicit anonymous/guest SMB and NFS enumeration
--web-check            Check common web surfaces
--graph                Build interactive topology HTML
--public-ip            Opt in to an external public-IP lookup
--max-hosts N          Pre-scan address safety cap
--output-dir PATH      Choose report directory
```

## Development checks

```powershell
python -m compileall -q lanrecon_pro
pytest -q
```

## License

LANRecon Pro is released under the [MIT License](LICENSE).
