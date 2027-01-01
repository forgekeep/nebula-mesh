# nebula-agent

The `nebula-agent` is the client-side counterpart to `nebula-mgmt`. It enrolls a host
into a network, polls the management server for configuration updates, writes Nebula's
`config.yml`, `host.crt`, `host.key`, and `ca.crt`, and signals `nebula` to pick up
managed updates.

This document covers production usage — installation, configuration, day-2 operations
and troubleshooting. The 30-second walkthrough lives in the project [README](../README.md).

## How it works

```
┌──────────────────┐        HTTPS (Bearer cert)        ┌────────────────────┐
│   nebula-agent   │  ───────────────────────────────▶ │     nebula-mgmt    │
│  (runs alongside │  GET /api/v1/agent/updates        │   (server + UI)    │
│   nebula on a    │  ◀───────────────────────────────  │                    │
│       host)      │     config.yml + host cert + CA   │                    │
└──────────────────┘                                    └────────────────────┘
        │
        │ atomic write
        ▼
   /etc/nebula/{config.yml, host.crt, host.key, ca.crt}
        │
        │ nebula_reload_command, else SIGHUP to nebula_pid_file
        ▼
   nebula.service
```

The agent does **not** require a Nebula tunnel to reach the management server; it
talks plain HTTPS over the regular network. Once Nebula is up, the agent can keep
running and continue to update certificates as they approach expiry.

## Runtime requirements

- A Linux/BSD host with the `nebula` binary already installed (the agent does not
  manage the Nebula process itself, only its config and certs).
- Outbound HTTPS access to the management server's `--server` URL.
- Permission to read & write the agent's `data_dir` (`/etc/nebula` by default).
- If signalling Nebula via PID file, permission to send `SIGHUP` to that PID
  (typically root, or `CAP_KILL`).
- If reloading via `nebula_reload_command`, a `sh` (or `cmd.exe`) on the host and
  whatever privileges the command itself needs — talking to the service manager
  usually means root. See [Reload command contract](#reload-command-contract).
- Write access to the parent directory of `signing_key_path` (`/etc/nebula-agent/` by default). For non-root deployments override this path to a directory the agent user owns.
- ~10 MB of disk for the binary; runtime memory < 20 MB.

## Installation

### Supported release matrix

Each tagged release ships pre-built `nebula-agent` binaries for the OS/arch
combinations listed below. The list aligns with the platforms Slack Nebula
itself supports for production use; less common Nebula targets (mips, ppc64,
openbsd, netbsd, ios, android) are *not* published — build from source if
you need them.

| OS | Architecture | Archive suffix | Notes |
|---|---|---|---|
| linux | amd64 | `linux_amd64.tar.gz` | Tested. Recommended default. |
| linux | arm64 | `linux_arm64.tar.gz` | Tested. Raspberry Pi 4/5 64-bit OS, AWS Graviton, … |
| linux | arm (v7) | `linux_armv7.tar.gz` | Built, not regularly tested. Raspberry Pi 3 / 32-bit Pi OS. |
| darwin | amd64 | `darwin_amd64.tar.gz` | Intel Macs. |
| darwin | arm64 | `darwin_arm64.tar.gz` | Apple Silicon. |
| freebsd | amd64 | `freebsd_amd64.tar.gz` | Built. Use with the FreeBSD Nebula port. |
| freebsd | arm64 | `freebsd_arm64.tar.gz` | Built, not regularly tested. |
| windows | amd64 | `windows_amd64.zip` | Built. SIGHUP-based reload is unavailable on Windows — leave `nebula_pid_file` empty and set `nebula_reload_command` (e.g. a service restart), or restart Nebula manually. |

Unsupported targets and reasoning:

- `windows/arm64` — buildable, but no demand and no test coverage. Open an
  issue if you need it.
- `linux/mips*`, `linux/ppc64*`, `linux/riscv64` — Nebula upstream builds for
  these; we do not yet, to keep the release size manageable. Build from
  source: `GOOS=linux GOARCH=riscv64 go build ./cmd/nebula-agent`.
- `openbsd`, `netbsd`, `ios`, `android` — operationally impractical for a
  long-running polling agent.

### 1a. From a Linux distro package (recommended on Debian / Ubuntu / RHEL)

Each tagged release publishes `.deb` and `.rpm` packages for `amd64` and `arm64`:

```sh
# Debian / Ubuntu
curl -fsSL -O https://github.com/forgekeep/nebula-mesh/releases/download/<version>/nebula-agent_<version>_linux_amd64.deb
sudo apt install ./nebula-agent_<version>_linux_amd64.deb

# RHEL / Fedora / CentOS Stream / Rocky / Alma
sudo rpm -i https://github.com/forgekeep/nebula-mesh/releases/download/<version>/nebula-agent_<version>_linux_amd64.rpm
```

The package:

- installs `/usr/bin/nebula-agent` and `/lib/systemd/system/nebula-agent.service`;
- ships an example config at `/etc/nebula-agent/agent.example.yml`;
- creates the `nebula-agent` system user/group for future hardening;
- on fresh install runs `systemctl enable --now nebula-agent.service` so the daemon comes up immediately in **idle-standby** (#88) — no enrollment yet, no server traffic, journal logs one hint and the process sleeps;
- on upgrade leaves the current enable-state alone, and leaves `/etc/nebula-agent/agent.yml` and `/etc/nebula/{host.crt,host.key,ca.crt,config.yml}` untouched;
- on removal stops and disables the service but keeps `/etc/nebula-agent` and `/etc/nebula` intact (so host keys survive accidental removals). `apt purge` / `dnf remove --purge` will additionally delete the system user.

Bind the host with `nebula-agent enroll --server URL --token-file PATH` after
install. The running daemon detects the freshly written files within ~10 seconds
and transitions from idle-standby to the poll loop without a restart. See
[Enrollment](#enrollment) for the full flow.

Checksums for every artifact are published in `checksums.txt` next to the package.

### 1b. From a release archive (other platforms)

For platforms without a native package (macOS, FreeBSD, Windows, Linux/arm v7),
replace `<version>` and `<platform>` as needed:

```sh
curl -fsSL -o nebula-agent.tar.gz \
  https://github.com/forgekeep/nebula-mesh/releases/download/<version>/nebula-agent_<platform>.tar.gz
tar -xzf nebula-agent.tar.gz
sudo install -m 0755 nebula-agent /usr/local/bin/
```

Verify:

```sh
nebula-agent version
```

### 2. As a systemd service

A reference unit lives at [`deploy/systemd/nebula-agent.service`](../deploy/systemd/nebula-agent.service).
It pulls config from `/etc/nebula-agent/agent.yml`, runs as root (needed for `chmod 0600`
on the host key and for sending `SIGHUP` to Nebula), and is hardened with the usual
`ProtectSystem=strict` + `SystemCallFilter` knobs.

```sh
sudo install -m 0644 deploy/systemd/nebula-agent.service /etc/systemd/system/
# Prepare and remove the private token file as described in Enrollment below.
sudo nebula-agent enroll --server https://mgmt.example.com:8080 --token-file /run/nebula-enroll.token
sudo systemctl daemon-reload
sudo systemctl enable --now nebula-agent.service
journalctl -u nebula-agent.service -f
```

The two units are independent: `systemctl restart nebula-agent` does **not** restart
Nebula, and `systemctl stop nebula` leaves the agent polling — so it keeps collecting
config updates while Nebula is down, and a `nebula_reload_command` that restarts
Nebula does not take the agent down with it. The unit therefore declares no
`PartOf=nebula.service`; see [Reload command contract](#reload-command-contract) before
adding one in a drop-in.

The supplied unit grants writes only below `/etc/nebula`. If an imported or
fresh installation keeps its config or PKI in another directory, add that
directory through a systemd drop-in; the agent does not edit the unit:

```ini
# sudo systemctl edit nebula-agent.service
[Service]
ReadWritePaths=/srv/nebula
```

Then run `sudo systemctl daemon-reload && sudo systemctl restart
nebula-agent.service`. Include the parent directory of every configured
`nebula_config_path`, `nebula_ca_path`, `nebula_cert_path` and
`nebula_key_path`. The first managed config replacement also creates the
owner-only backup `<nebula_config_path>.pre-nebula-mesh.<import_session_id>` in
the config directory.

### 3. As a Windows service

[`deploy/windows`](../deploy/windows/README.md) does everything in this section
in one run — it downloads and checksum-verifies both Nebula and the agent,
installs and hardens them, prompts for the server URL and enrollment token, and
registers both services. Either as a graphical wizard
(`nebula-mesh-setup-<version>.exe`, built by `build-installer.ps1`) or from an
elevated PowerShell session:

```powershell
.\Install-NebulaMesh.ps1
```

The manual steps below are the reference for what it does, and what to do when
you want a different layout.

The Windows archive contains the same `nebula-agent.exe` used interactively.
Run the following commands from an elevated PowerShell session. Install the
binary below `%ProgramFiles%` before registering the service: Windows runs it as
`LocalSystem`, so a binary replaceable by ordinary users would be a local
privilege-escalation path.

```powershell
$InstallDir = Join-Path $env:ProgramFiles 'Nebula Mesh'
$AgentRoot = Join-Path $env:ProgramData 'Nebula Mesh\Agent'
$NebulaRoot = Join-Path $env:ProgramData 'Nebula'
$AgentExe = Join-Path $InstallDir 'nebula-agent.exe'
$AgentConfig = Join-Path $AgentRoot 'agent.yml'

New-Item -ItemType Directory -Force $InstallDir, $AgentRoot, $NebulaRoot | Out-Null
Copy-Item .\nebula-agent.exe $AgentExe

# Remove inherited write access. SYSTEM and local Administrators retain full control.
icacls.exe $InstallDir /inheritance:r /grant:r `
  '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T /C
icacls.exe $AgentRoot /inheritance:r /grant:r `
  '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T /C
icacls.exe $NebulaRoot /inheritance:r /grant:r `
  '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T /C
```

Enroll the host with a one-time token file supplied through your deployment
system. Use the same config path that will be stored in the service definition,
then remove the token file:

```powershell
$TokenFile = Join-Path $AgentRoot 'enroll.token'
& $AgentExe enroll `
  --server https://mgmt.example.com:8080 `
  --token-file $TokenFile `
  --config $AgentConfig `
  --data-dir $NebulaRoot
Remove-Item $TokenFile
```

Register and start the service:

```powershell
& $AgentExe service install --config $AgentConfig
& $AgentExe service start
Get-Service NebulaMeshAgent
```

`install` records an automatic-start `NebulaMeshAgent` service running as
`LocalSystem`. Fatal exits are restarted after five seconds. You may also
install before enrollment: the service stays in idle-standby and detects the
new config and keys within about ten seconds after `enroll` completes.

Agent logs are written to the Windows Application Event Log:

```powershell
Get-WinEvent -FilterHashtable @{
  LogName = 'Application'
  ProviderName = 'NebulaMeshAgent'
} -MaxEvents 20
```

Control or remove the service with:

```powershell
& $AgentExe service restart
& $AgentExe service stop
& $AgentExe service uninstall
```

Uninstalling the service does not delete `agent.yml`, certificates, or private
keys. Windows cannot use the Unix `SIGHUP` mechanism, so leave
`nebula_pid_file` empty and either set `nebula_reload_command` to restart the
Nebula service (e.g. `sc stop nebula & sc start nebula`) or restart it
manually after managed config updates when required.

### 4. Docker / sidecar

The agent is published as its own image, `ghcr.io/forgekeep/nebula-agent`
(the server ships separately as `ghcr.io/forgekeep/nebula-mgmt`). The agent
image already runs `run --config /etc/nebula-agent/agent.yml` by default, so a
sidecar just shares `/etc/nebula` between `nebula` and the agent container:

```yaml
# docker-compose snippet
services:
  nebula:
    image: nebulaoss/nebula:latest
    volumes: [nebula-conf:/etc/nebula]
    network_mode: host
    cap_add: [NET_ADMIN]
  nebula-agent:
    image: ghcr.io/forgekeep/nebula-agent:latest
    volumes:
      - nebula-conf:/etc/nebula
      - ./agent.yml:/etc/nebula-agent/agent.yml:ro

volumes:
  nebula-conf:
```

The PID file approach does not translate cleanly to containers; either run Nebula
under its own supervisor that watches `config.yml` for changes, or restart the
Nebula container when the agent rewrites configuration.

## Advanced per-host configuration

The host creation page (`/ui/hosts/new`) and the REST API (`POST /api/v1/hosts`)
support an optional **advanced** block for per-host overrides. The basic form
is unchanged; the advanced fields appear behind a collapsed *Advanced
configuration* details section in the UI and as a structured `advanced`
object in the API:

```jsonc
{
  "network_id": "…", "name": "edge-1", "nebula_ips": ["10.0.0.1"],
  "advanced": {
    "listen_host": "10.0.0.1",   // override default 0.0.0.0
    "mtu": 1300,                  // tun.mtu
    "tun_device": "nebula1",      // tun.dev
    "punchy": false,              // disable hole-punching for this host
    "punchy_respond": true,       // connect back out to peers that could not reach this host
    "unsafe_routes": [
      { "route": "192.168.10.0/24", "via": "10.0.0.99" }
    ],
    "firewall_inbound": [
      { "port": "22", "proto": "tcp", "group": "admin" },
      { "port": "443", "proto": "tcp", "cidr": "10.0.5.0/24" },
      { "port": "any", "proto": "any", "group": "gw",
        "local_cidr": "192.168.10.0/24" }
    ],
    "extra_endpoints": ["192.168.1.10:4242"]  // lighthouses only, see below
  }
}
```

All advanced fields are optional. Omitted / empty fields inherit the network
default — render output for those hosts is byte-identical to a host with no
advanced block. Server-side validation rejects:

- `mtu` outside the 576–8937 range;
- non-IP `listen_host`;
- whitespace or slashes in `tun_device`;
- malformed CIDR or non-IP `via` in `unsafe_routes`;
- `firewall_inbound` rules with a proto outside `any`/`tcp`/`udp`/`icmp`, a
  port that is not `any`, a single port `1-65535` or an ascending range
  `a-b`, an overlong (>64 chars) group, no peer selector at all, both a
  `group` and a `cidr`, a `cidr`/`local_cidr` that is neither a CIDR nor
  `any`, or more than 64 rules;
- `extra_endpoints` on a host whose role is not `lighthouse` or
  `lighthouse+relay`, entries that are not a literal `IP:PORT` (IPv6 in
  brackets, no zone), unspecified, loopback, multicast or IPv6 link-local
  addresses, port 0, duplicates, a repeat of `public_ip:listen_port` (an
  IPv4-mapped IPv6 address counts as its IPv4 form), or more than 8 entries.

`punchy_respond` maps to Nebula's `punchy.respond`: a host behind a difficult
(symmetric) NAT connects back out to peers that failed to reach it, instead of
staying unreachable until it sends traffic itself. Unset, the key renders only
for mobile hosts, which pin it to `false` because the mobile app drives its own
reconnection; an explicit `punchy_respond` wins over that pin, so a mobile
bundle can carry `respond: true` when the operator asks for it.

### Settings that depend on the host's Nebula release

The server renders config for the Nebula release each host runs (see
[Nebula version report](#nebula-version-report)); `advanced.nebula_version`
sets it for a host without an agent, such as a mobile client. Nebula 1.10 and
newer are supported. A host with an unknown version gets the conservative
config every supported release understands.

| Field | Nebula key | Rendered for |
|---|---|---|
| `routines` (1–64) | `routines` | every release |
| `udp_offloads`, `tun_offloads` | `listen.udp_offloads`, `tun.use_offloads` | 1.12+, Linux |
| `pin_threads`, `pin_threads_key` (`pid`/`port`), `cpu_affinity` | `tun.pin_threads`, `tun.pin_threads_key`, `tun.cpu_affinity` | 1.12+, Linux; need `routines` above 1 |
| `local_api_control_enabled`, `local_api_control_group` | `local_api.control.enabled`, `local_api.control.group` | 1.12+ |

Saving a field that the host's known release or OS cannot use fails with the
reason. When the version is unknown the field is stored and renders once the
host reports a release that supports it. The host page lists every stored
field the host does not get and says why. `routines`, offloads and thread
pinning take effect only after Nebula restarts; see
[Keys that need a Nebula restart](#keys-that-need-a-nebula-restart).

### Network host DNS (experimental)

The networks page sets split DNS when a network is created and changes it for
each network in the list. `PUT /api/v1/networks/{id}/host-dns` does the same
through the API:

```json
{"nameservers": ["10.0.0.53"], "match_domains": ["mesh.example"], "search_domains": []}
```

The server renders it as Nebula's `dns` stanza for hosts running Nebula 1.12+
on macOS or Windows; Nebula needs root or admin there to change the resolver.
On Windows the host also needs `advanced.tun_device`, which Nebula passes as
the adapter to configure. The server rejects any value Nebula's own DNS check
would reject, because Nebula refuses to start on one.
Nebula marks the stanza experimental, so treat it as use at your own risk.
`match_domains` must list at least one domain: sending every lookup to the
overlay nameservers is not offered. Each `search_domains` entry must fall under
a `match_domains` entry. Empty `nameservers` turns the stanza off. An update
makes every host in the network receive its config again. The host page shows
whether the host gets the stanza.

### Per-host inbound firewall rules

`advanced.firewall_inbound` appends host-specific inbound rules **after** the
network-wide firewall policy in the rendered `config.yml` — additive only,
inbound only; the network policy and the outbound section are never modified.
In the UI the rules are entered one per line as
`PORT/PROTO from GROUP [cidr=<CIDR>] [local_cidr=<CIDR>]`
(e.g. `443/tcp from web`, `8000-9000/udp from monitoring`). A rule with group
`any` renders as `host: any` (matches every peer), same as the network
policy. Changing these rules re-publishes only the affected host's config on
its next poll. Mobile bundles include them too. Note that mesh import always
captures firewall policy at network level — per-host rules are never derived
from imported configs.

The API refuses a network policy with a rule that Nebula cannot load, because
hosts would refuse their whole config: `proto` is `any`, `tcp`, `udp` or
`icmp`, and `port` is `any`, `fragment`, a port `0-65535` (`0` means any) or an
ascending range `a-b`.

#### Address-scoped rules: `cidr` and `local_cidr`

Both the network policy and per-host rules accept Nebula's
[`cidr` and `local_cidr`](https://nebula.defined.net/docs/config/firewall/)
fields. Each takes a prefix (`10.0.0.0/24`, `fd00::/8`, `0.0.0.0/0`, `::/0`) or
the literal `any`, meaning any address of any family.

- **`cidr`** scopes the rule by the *peer's* overlay address. It is a peer
  selector, so it stands in place of `group` rather than alongside it:
  `{"port": "443", "proto": "tcp", "cidr": "10.0.5.0/24"}` allows 443/tcp from
  any peer addressed in `10.0.5.0/24`, whatever its groups.
- **`local_cidr`** scopes the rule by the *local* address the traffic is
  destined to (inbound) or sourced from (outbound). It is not a selector — it
  narrows whichever selector the rule already has:
  `{"port": "any", "proto": "any", "group": "gw", "local_cidr": "192.168.10.0/24"}`
  allows the `gw` group to reach only the addresses in `192.168.10.0/24`.

Nebula evaluates a rule as
`port AND proto AND (ca_sha OR ca_name) AND (host OR group OR groups OR cidr) AND local_cidr`.
Because the peer selectors are OR'd, a rule listing both a `group` and a `cidr`
matches "that group **or** that prefix" — wider than either alone, and rarely
what an operator means. Both the API and the renderer therefore reject a rule
carrying both; write two rules when you genuinely want the union. A rule with
no selector at all is likewise rejected: Nebula reads the empty selector as
match-any.

`local_cidr` is what makes a rule apply to addresses you serve through
`unsafe_routes`. By default Nebula restricts `local_cidr` to the overlay
networks in the host's own certificate, so traffic for an unsafe-routed prefix
matches no inbound rule until a rule names that prefix (or `any`) explicitly.
A relay/gateway host advertising `192.168.10.0/24` via `unsafe_routes` needs a
rule whose `local_cidr` covers `192.168.10.0/24` before peers can reach it.

That firewall rule is necessary but **not sufficient** — see
[Routing to a non-Nebula network](#routing-to-a-non-nebula-network) for the
certificate half, without which the rule is never even evaluated.

#### IPv6 and protocols Nebula does not parse

Nebula classifies an IPv6 packet by its next header. The protocols it does not
parse — SCTP, GRE, IP-in-IP and the rest — carry no ports it can match on, so
such a packet matches only a rule with `proto: any`. A `tcp`, `udp` or `icmp`
rule never covers it.

Before v1.11.1 that did not hold. A crafted payload could steer the classifier
into reading one of these packets as TCP or UDP, and it then matched a `tcp` or
`udp` rule. That was a firewall bypass, closed in
[slackhq/nebula#1840](https://github.com/slackhq/nebula/pull/1840).

This reaches existing meshes rather than new ones. If you carry one of these
protocols over an IPv6 overlay and it works today under a `tcp` or `udp` rule,
it is passing through the bypass and will stop once those hosts move to Nebula
v1.11.1. Add a rule with `proto: any`, scoped by `group`, `cidr` or
`local_cidr`, before you upgrade them. The rule vocabulary here is
`any`/`tcp`/`udp`/`icmp`, so `any` is the only way to name these protocols at
all.

The same release fixed IPv6 ICMP classification: the type byte was read at the
wrong offset, so conntrack never picked up the echo identifier. That affects
`proto: icmp` rules on IPv6 overlays, which is the inbound policy a new network
starts with.

### Routing to a non-Nebula network

Reaching a network that does not run Nebula takes three independent pieces of
configuration, on two different hosts. Missing any one of them fails silently:
the packet is dropped without a log line, which looks like a peer or LAN
outage rather than a configuration error.

Say `gw` (overlay `10.0.0.99`) fronts the LAN `192.168.10.0/24`:

1. **On every host that wants to reach the LAN** — `advanced.unsafe_routes`
   pointing at the gateway:
   ```json
   { "route": "192.168.10.0/24", "via": "10.0.0.99" }
   ```
   This only installs a route into the tun device. It is the *consumer* half.

2. **On the gateway** — `unsafe_networks` on the host itself (top-level, beside
   `groups`, not under `advanced`):
   ```json
   { "unsafe_networks": ["192.168.10.0/24"] }
   ```
   This is the *provider* half, and it is the one that is easy to miss because
   it does not appear in any config file. Nebula authorizes routing on the
   **certificate**: the prefix is signed into the cert's unsafe networks, and a
   gateway whose cert omits it silently refuses to route. Worse, both ends
   compute their routable set from the certificate too, so traffic toward
   `192.168.10.x` is dropped in `Firewall.Drop` as `ErrInvalidLocalIP` —
   *before* any firewall rule is consulted. A perfectly correct `local_cidr`
   rule is dead code until the certificate carries the prefix.

   `unsafe_networks` is certificate-bound state, like `nebula_ips` and
   `groups`: editing it sets `pending_rekey`, so the gateway's next poll
   answers `rekey_required` with a fresh enrollment token sealed to the current
   Nebula key, and the agent re-enrolls with a new keypair. The new certificate carries the prefix. The
   agent therefore has to be running and able to reach the server for the
   change to take effect — it is not a server-side re-sign.

3. **On the gateway** — an inbound firewall rule whose `local_cidr` covers the
   prefix, per the section above, plus `net.ipv4.ip_forward=1` on the gateway
   host itself for any destination beyond the gateway's own addresses.

A quick way to confirm the certificate half on a running gateway is
`nebula-cert print -path /etc/nebula/host.crt`: the prefix must appear under
the certificate's unsafe networks. An empty list there is the whole bug.

### Multiple overlay addresses per host

As of version 0.3.0, hosts can be assigned multiple overlay addresses from a network's
CIDR prefixes. This enables:

- **Dual-stack networks** — assign both IPv4 and IPv6 addresses to the same host.
- **Segmented address plans** — assign hosts from multiple subnets within the same Nebula network.

The `nebula_ips` field contains the ordered list of addresses:

```jsonc
{
  "name": "dual-stack-host",
  "nebula_ips": ["10.42.0.10", "fd00:42::10"],
  "network_id": "…"
}
```

When a host is created with multiple addresses, the issued certificate contains all prefixes
in the declared order. The configuration generated for the host includes all addresses in
`static_host_map` (one entry per address for each lighthouse) and `lighthouse.hosts` (all
addresses of all lighthouses). Reordering the `nebula_ips` list will trigger a new certificate
issuance on the next agent poll.

**API Note:** The legacy singular fields (`nebula_ip`, `cidr`) were removed in v0.3.0. If you
are migrating from an earlier version, replace:
- `"nebula_ip": "10.42.0.10"` → `"nebula_ips": ["10.42.0.10"]`
- `"cidr": "10.42.0.0/24"` → `"cidrs": ["10.42.0.0/24"]`

## Configuration

The agent reads a YAML config file. The shipped template is
[`configs/agent.example.yml`](../configs/agent.example.yml):

```yaml
server_url: "https://mgmt.example.com:8080"   # management server base URL
data_dir: "/etc/nebula"                       # where host.crt/host.key/ca.crt/config.yml live
poll_interval: "30s"                          # how often to ask for updates
nebula_config_path: "/etc/nebula/config.yml"  # full path to the rendered nebula config
nebula_pid_file: "/run/nebula.pid"            # optional — if set, SIGHUP'd on changes
# nebula_reload_command: "systemctl reload nebula"  # optional — replaces the SIGHUP when set
# nebula_restart_command: "systemctl restart nebula"  # optional — replaces the reload for startup-only keys
# nebula_binary_path: "/usr/local/bin/nebula"       # optional — binary whose version is reported; default: nebula on PATH
signing_key_path: "/etc/nebula-agent/host.signing.key"  # Ed25519 PoP signing key — parent dir must be writable by the agent user
```

| Field | Default | Notes |
|---|---|---|
| `server_url` | (required) | Must be reachable from the host. Must be `https://` unless the host is loopback — a plaintext `http://` URL on any other host is refused at startup because the enrollment token and rendered Nebula config would transit in cleartext. |
| `data_dir` | `/etc/nebula` | Owned by `root:root` 0700. Holds `host.key` (0600), `host.crt`, `ca.crt`, `config.yml`. |
| `poll_interval` | `30s` | Lower values reduce convergence time but increase server load. 5s–5m is the practical range. |
| `nebula_config_path` | `/etc/nebula/config.yml` | The agent overwrites this file atomically. |
| `nebula_pid_file` | (empty) | When set and the file holds a numeric PID, the agent sends `SIGHUP` after every successful write. |
| `nebula_reload_command` | (empty) | When set, run through the system shell (`sh -c`, `cmd /C` on Windows) after every successful write **instead of** the SIGHUP — takes precedence over `nebula_pid_file`. Use it to hook a service manager, e.g. `systemctl reload nebula`. See [Reload command contract](#reload-command-contract). |
| `nebula_restart_command` | (empty) | Run through the system shell **instead of** the reload when a delivered config changes keys Nebula reads only at startup. Same contract as `nebula_reload_command`. See [Keys that need a Nebula restart](#keys-that-need-a-nebula-restart). |
| `nebula_binary_path` | (empty) | The nebula binary whose version the agent reports to the server. Empty looks `nebula` up on `PATH`. See [Nebula version report](#nebula-version-report). |
| `signing_key_path` | `/etc/nebula-agent/host.signing.key` | Ed25519 PoP signing key (ADR 0004). Override for non-root setups so the parent directory is writable by the agent user. |
| `allow_insecure_http` | `false` | Opts out of the `https`-required guard on `server_url` (or pass `--insecure-http`). Only for isolated lab networks; credentials transit in the clear. |

### Nebula version report

Before each poll the agent tells the server which Nebula release and OS the
host runs, so the server can render config for that release. It runs
`<nebula_binary_path> -version`, reads the `Version: X.Y.Z` line, and sends a
signed `POST /api/v1/agent/runtime/{os}/{version}`. It runs the binary again
only when the file changes. It reports when the result differs from the last
accepted report, and once a day otherwise, so a server restored from an older
backup learns the release again. After a Nebula upgrade the next poll therefore reports
the new version and receives config rendered for it.

The report never blocks a poll:

- If the binary is missing or its output has no version line, the agent logs
  a warning once and retries on later polls.
- If the server answers 404 because it predates the endpoint, the agent stops
  reporting until it restarts.

Until a report arrives, the server renders the conservative config that every
supported Nebula release (1.10 and newer) understands. The host page shows the
reported version, OS and report time.

### Keys that need a Nebula restart

Nebula reads some keys only at startup, among them `listen.port`, `routines`,
offloads and thread pinning. A reload leaves their running values in place:
Nebula 1.12 logs that a restart is needed, and older releases say nothing.

Before writing a delivered config, whether it arrives by poll or through a
server-requested rekey, the agent compares those keys with the file on disk. The
list comes from Nebula 1.12 and applies to every release.

- If a key changed and `nebula_restart_command` is set, the agent runs the
  command instead of the reload. The command gets the same 30-second bound and
  process-group handling as the reload command.
- If no command is set, or the command fails, the agent reloads so reloadable
  changes still apply. It does not retry the command, because the file is
  already written and later polls see no difference. It reports the restart as
  pending, and the host page shows that until the mark is cleared.
- The mark clears when `nebula_pid_file` names a new process, or when a later
  `nebula_restart_command` succeeds. An operator can also clear it on the host
  page. A host with no PID file relies on that button.

The mark lives in `nebula-restart-pending.json` in `data_dir`, so it survives an
agent restart. The Windows installer sets `nebula_restart_command` to the same
service restart as the reload. On a Windows host installed before this setting
existed, the reload already restarts Nebula, yet the host page can still show a
pending restart until the installer runs again or an operator clears the mark.

### Reload command contract

`nebula_reload_command` replaces the SIGHUP for hosts where Nebula exposes no
usable PID file, where a service manager owns the process, or on Windows where
`SIGHUP` does not exist. It runs after every successful write and before the
config acknowledgement, as the agent's own user and under whatever hardening
its service unit applies.

What the agent guarantees:

- **Bounded.** The command gets 30 seconds. On expiry the agent terminates the
  whole process group — `taskkill /T` on Windows — not just the shell, then
  stops draining output 2s later. A single stuck grandchild cannot wedge the
  poll loop. Stopping the agent applies the same termination immediately
  rather than waiting the timeout out.
- **Load-bearing.** A non-zero exit *or* a timeout suppresses the config ack.
  The server keeps the version pending and redelivers it on the next poll, so
  a failed reload is retried instead of being silently recorded as applied.
- **Bounded output.** Up to 8 KiB of combined stdout/stderr is quoted in the
  `failed to reload nebula` log line. Beyond that the agent counts and drops
  rather than buffers, so a chatty or runaway hook cannot grow its memory.
- **Verbatim.** The string reaches the interpreter exactly as written in
  `agent.yml`, quotes and redirections included.

What the command must not do:

> **The command must not stop or restart `nebula-agent`, directly or
> indirectly.** The hook runs inside the agent's own process tree — under
> systemd, its control group. Anything that takes the agent down kills the hook
> mid-flight, before the ack: the restarted agent is handed the same config
> version again and runs the same command again. That is a restart loop, and it
> presents as a flapping tunnel rather than as a configuration mistake.

This is why the shipped
[`nebula-agent.service`](../deploy/systemd/nebula-agent.service) deliberately
declares no `PartOf=`, `BindsTo=` or `Requires=nebula.service`: with any of
those, `systemctl restart nebula` inside the hook tears down the agent as
collateral. If you replaced the unit or added a drop-in that couples them, pick
one of:

| Situation | Safe command |
|---|---|
| Nebula supports reload (preferred) | `systemctl reload nebula` — `reload` is propagated by no dependency type, so it stays safe even under a unit that couples the two. |
| Restart needed, shipped unit | `systemctl restart nebula` — the units are independent, so the agent survives to send the ack. |
| Restart needed, units coupled | None. Drop the coupling; there is no command that makes this safe. |

That last row is not a hedge. Moving the restart out of the agent's control
group — `systemd-run --collect --wait …`, the obvious workaround — does not
help: it keeps the *restart* alive, but the propagation still tears the agent
down before it acks, so the loop is unchanged. Measured on a coupled pair, both
the plain and the `systemd-run` form produced three restarts in three seconds
and zero acks.

Smaller sharp edges, in rough order of how often they bite:

- **Exit status is the only signal.** A command that returns 0 without having
  reloaded anything is acknowledged as delivered.
- **Polling is serialized.** A slow hook delays the next poll by however long
  it runs. Shutdown is not delayed: stopping the agent cancels an in-flight
  hook, terminates its process group, and suppresses the ack, so the next
  start re-applies and retries.
- **Do not leave background processes on the hook's stdout/stderr.** The agent
  stops reading shortly after the command exits, so anything still holding
  that pipe gets `EPIPE`/`SIGPIPE` on its next write. Hand long-lived
  processes to a service manager, or redirect them (`>/dev/null 2>&1 &`).

## Enrollment

A host's first contact requires an **enrollment token** issued by the management
server. The token is single-use and short-lived (24h by default).

### 1. On the management server

Create the host record and grab its token via either the UI or the CLI:

```sh
nebula-mgmt host create \
  --server https://mgmt.example.com:8080 \
  --api-key-file "$API_KEY_FILE" \
  --network "$NETWORK_ID" \
  --name web-1 \
  --ip 192.168.100.10
# prints:
#   Host created: web-1 (ID: <uuid>)
#   Enrollment token: <token>
```

Capture the token — it is shown only once. If you lose it, the operator can rotate
it through `POST /api/v1/hosts/{id}/enrollment-token` (or via the UI).

### 2. On the host

After `apt install` / `dnf install`, `nebula-agent.service` is already running in **idle-standby** (#88) — confirm via `systemctl status nebula-agent`. Put the token in a root-owned file with mode `0600` (for example `/run/nebula-enroll.token` on Linux), using a secret manager or an editor rather than typing it into a command. Then bind the host:

```sh
sudo nebula-agent enroll \
  --server https://mgmt.example.com:8080 \
  --token-file /run/nebula-enroll.token
```

Remove the temporary file once enrollment finishes. Migrate scripts that used
`--token` to `--token-file`: `--token` is no longer accepted. Existing enrolled
agents do not need to enroll again.

The `enroll` subcommand:

- generates both keypairs (X25519 for Nebula + Ed25519 for poll signatures);
- hits `POST /api/v1/enroll` on the server;
- writes `agent.yml` atomically (mode 0600) and writes each enrollment file to its
  configured path after checking every destination directory;
- runs **one** confirmation signed poll so you see `enrollment successful (confirmation poll OK)` in the same command;
- exits 0.

The token is single-use and is not saved by the agent. Pass `--force` to overwrite an existing enrollment (e.g. after key compromise) — without `--force` the command refuses to clobber `host.crt` / `agent.yml`.

To write the rendered Nebula config somewhere other than `<data-dir>/config.yml` (e.g. when Nebula reads its config from a custom path), pass `--nebula-config-path`. The value is recorded as `nebula_config_path` in `agent.yml`, and both the initial enrollment and the running daemon write the config there.

After a successful enrollment the agent owns the following files:

| Path | Mode | Owner | Contents |
|---|---|---|---|
| `/etc/nebula-agent/agent.yml` | 0600 | agent | Agent daemon config (server URL, poll interval, paths). |
| `/etc/nebula-agent/host.signing.key` | 0600 | **agent** | Ed25519 private key used only by the agent to sign poll requests (ADR 0004). Lives outside `/etc/nebula/` because Nebula does not read it. |
| `/etc/nebula/host.key` | 0600 | Nebula | X25519 private key for the Nebula Noise handshake. |
| `/etc/nebula/host.crt` | 0644 | Nebula | Signed certificate of this host. |
| `/etc/nebula/ca.crt` | 0644 | Nebula | CA certificate (trust anchor for peer-cert verification). |
| `/etc/nebula/config.yml` | 0644 | Nebula | Rendered Nebula config (lighthouses, firewall, …). |

The running daemon detects all four required files (`agent.yml`, `host.crt`, `host.signing.key`) within ~10 s and transitions from idle-standby to the poll loop without a restart.

### 3. Containers / non-systemd setups

For Docker and other systemd-less environments, mount the token as a private secret file and use the enroll-and-poll form:

```sh
sudo nebula-agent \
  --server https://mgmt.example.com:8080 \
  --token-file /run/secrets/nebula-enroll.token
```

That invocation enrolls and **then** starts the poll loop in the foreground. Use it as the container's main process (`ENTRYPOINT`).

CLI overrides for the running daemon (e.g. `--poll-interval 60s`) take effect only with `--update-config`; otherwise a warning is logged and the on-disk file wins:

```sh
sudo nebula-agent --update-config --poll-interval 60s
```

### Legacy subcommands (deprecated)

`nebula-agent run` is a deprecated alias for `nebula-agent` without a subcommand:

```sh
sudo nebula-agent run --config /etc/nebula-agent/agent.yml
```

It prints a deprecation warning on stderr; switch to the unified form when
convenient.

## Import an existing mesh

Use a mesh import when Nebula already runs on the hosts and you want the server
to adopt its CA, certificates, routes, lighthouses, relays, firewall and
blocklist.

### 1. Import the existing CA

Open `/ui/cas/import`, or run:

```sh
nebula-mgmt ca import \
  --server https://mgmt.example.com:8080 \
  --api-key-file "$API_KEY_FILE" \
  --name production-existing \
  --cert-file /secure/ca.crt \
  --key-file /secure/ca.key
```

For an encrypted CA key, add `--passphrase-file /secure/ca.passphrase`. The CLI
decrypts the key locally and never puts the passphrase in argv or the request.
The CLI requires an explicit HTTPS `--server` URL with a trusted certificate, even
on loopback. If a proxy terminates TLS, protect the connection from the proxy
to `nebula-mgmt` as well; do not forward the private key over an unauthenticated
local HTTP port.

Create an empty Network bound to the imported CA. The server rejects a Network
that already has hosts, shares its CA with another Network, has a CA-scoped
blocklist, or uses a retired CA or a CA with an active successor.

### 2. Start collection

Open `/ui/mesh-imports/new`, select the Network and CA, and set the expected host
count when you know it. The server shows an `nmi_` import token once. This token
can register several hosts in that session until it expires, reaches the
configured host count, or an operator cancels or finalizes the session.

The import token only authorizes registration. After registration, the agent
uses its Ed25519 signing key for polls and config acknowledgements. You do not
need to reauthorize it with an enrollment token.

### 3. Run the agent on each existing host

Put the token in an owner-controlled file and point the agent at the config that
the running Nebula daemon uses:

```sh
sudo nebula-agent enroll \
  --server https://mgmt.example.com:8080 \
  --token-file /run/secrets/nebula-import-token \
  --nebula-config-path /etc/nebula/config.yml
```

The first run reads the effective config and prints the discovered files. It
stops before contacting the server. Review the manifest, then confirm the same
discovery:

```sh
sudo nebula-agent enroll \
  --server https://mgmt.example.com:8080 \
  --token-file /run/secrets/nebula-import-token \
  --nebula-config-path /etc/nebula/config.yml \
  --yes
```

The agent accepts a complete file-backed installation with clean absolute paths
for `pki.ca`, `pki.cert` and `pki.key`. It verifies the host key against the
certificate and the certificate against the imported CA. A partial install,
inline PKI or a mismatched key stops before a network request.

Compatibility is intentionally narrow for the first adoption flow:

| Existing installation | Import behavior |
|---|---|
| One Curve25519 CA certificate and one X25519 host certificate/key in regular files | Supported |
| `static_host_map`, `lighthouse`, `relay`, and `lighthouse+relay` roles, `listen`, `punchy` (including `punchy.respond`), `tun`, `unsafe_routes`, firewall and CA blocklist | Imported and reconciled |
| Unsafe networks carried in an existing host certificate | Imported into the host's `unsafe_networks`, so a gateway keeps its routing authority across the next re-issuance |
| Logging, stats and SSH daemon settings | Reported as warnings; server does not manage them |
| Other unsupported connectivity settings | Blocking preview issue |
| P256 CA, host certificate or private key | Rejected before registration |
| Inline PEM in `pki.ca`, `pki.cert` or `pki.key`, or `pkcs11:` keys | Rejected before registration |
| Directory/fragment-based Nebula configuration | Rejected; point `--nebula-config-path` at one effective file |
| Multiple CA roots in `pki.ca` | Rejected; import requires one exact current root |

Registration uploads a sanitized snapshot. The agent does not upload private
keys or arbitrary YAML values. It preserves the existing CA, certificate, key
and config files while the session has status `collecting`; signed polls return
`import_pending` without writing those files.

### 4. Review and finalize

The session page shows a normalized Host proposal with source snapshot IDs and
the status each Host will receive.
Resolve blockers such as missing lighthouse or relay endpoints, divergent
firewalls, firewall rules that Nebula cannot load, divergent blocklists and
unsupported connectivity settings.
Warnings for certificate expiry or optional settings require a checkbox
acknowledgement.

Finalize after the displayed count matches `expected_hosts`, when set, and you
have confirmed the inventory checkbox. Supply the complete current CA
revocation list as a JSON array of certificate fingerprints in the **Trusted CA
blocklist** field (REST: `trusted_blocklist`). Use the source CA’s trusted
revocation record, such as the operator-controlled configuration that distributes
`pki.blocklist`, not the imported snapshots or the preview. Enter `[]` only
after verifying that no certificates are revoked. If the snapshots and the
trusted list disagree, correct the source host configurations and recollect the
snapshots before retrying. Do not finalize if you cannot establish that list.

Freeze issuance on the source CA and use its independent issuance records to
fill **Trusted source CA certificate inventory** (REST: `trusted_certificates`).
Supply a JSON object with arrays `current` (the approved fingerprint for each
host) and `other_unexpired` (every other unexpired certificate signed by that
CA). Use an empty `other_unexpired` only after verifying there are none. The
server requires the registered fingerprints to match `current`, and revokes
`other_unexpired` before enabling management. Do not use agent snapshots to
fill either array. If complete issuer records are unavailable, enroll on a
new CA and remove the old CA from every peer’s trust instead.
The server rejects a stale revision or any Network, CA, Host-set or blocklist
change since collection began. A
successful finalize commits roles, endpoints, advanced settings, firewall and
blocklist in one transaction. Hosts whose certificate fingerprints appear in
the imported blocklist remain `blocked`; other Hosts become `enrolled`. A
matching blocklist row links to its blocked Host. Finalize also increments the
Network config version.

The next poll validates and writes the server-rendered config. Before replacing
an imported config, the agent creates an owner-only backup named
`<nebula_config_path>.pre-nebula-mesh.<import_session_id>`. It keeps the imported
certificate and key paths from the discovery profile. Certificate renewal then
uses the managed lifecycle.

A blocked imported agent receives `403 revoked` after finalize. Unblock it only
when you intend to authorize its existing identity again. Unblock deletes the
old certificate fingerprint from the CA blocklist and changes the Host to
`pending`; the server accepts the old Ed25519 signing key immediately. Every
Network using that CA receives a config version bump, so peers accept the old
Nebula certificate after they poll and apply the new blocklist. Run a separate
re-enrollment or force-rotate operation if you need new credentials. Unblock
does not provide an atomic credential replacement.

The REST workflow uses these protected endpoints:

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/mesh-imports` | Start collection and return the import token once. |
| `GET /api/v1/mesh-imports/{id}` | Read the current revision, blockers, warnings and normalized proposal. |
| `POST /api/v1/mesh-imports/{id}/rotate-token` | Replace the reusable import token. |
| `POST /api/v1/mesh-imports/{id}/cancel` | Cancel collection and remove its temporary importing hosts. |
| `POST /api/v1/mesh-imports/{id}/finalize` | Commit the acknowledged current proposal. |

### Token selection, retries and rollback

The operation chooses the token type; the UI has no generic token selector.
`Add Host` and re-enrollment issue single-host `nme_` enrollment tokens.
`Import existing mesh` and session token rotation issue reusable, session-bound
`nmi_` tokens. The agent checks local state and the prefix before network I/O:
an `nmi_` token without a complete existing installation is rejected, while an
`nme_` token on an existing installation requires explicit destructive
`--force`.

Retry `nebula-agent enroll ... --yes` with the same `nmi_` token and signing-key
path after a timeout. Registration is idempotent only for the same host
certificate and Ed25519 signing key. A prefix/state mismatch, expired or rotated
token, different signing key, duplicate overlay address, or completed session
returns an error instead of creating another identity.

The agent retries the final proof request once only when its accepted response
cannot be decoded or a transport error makes the outcome ambiguous. It reuses
the exact request bytes. An explicit response is never recovered through a poll:
`409 import_challenge_used` is recoverable only on that retry, while
`422 import_payload_conflict` and `409 agent_import_conflict` are errors.

The server allows two outstanding proof challenges per host certificate. A
`429 Too Many Requests` response leaves both existing challenges valid; wait
for the `Retry-After` interval and run the same command again. The session also
limits simultaneous outstanding challenges to twice `expected_hosts`, bounded
to 2–4096, or 4096 when the expected count is unknown. Start larger fleets in
waves; each successful registration frees capacity. Rotating the import token
invalidates all challenges issued for the previous token.

Before finalize, use Cancel in the session page or
`POST /api/v1/mesh-imports/{id}/cancel`. Cancellation removes temporary
`importing` hosts and records tombstones; it does not touch Nebula files. Start a
new session to retry. After finalize there is no conversion back to
`collecting`: stop the agents, restore each
`<nebula_config_path>.pre-nebula-mesh.<import_session_id>` if connectivity was
lost, and either fix the managed topology or restore the server database from a
pre-finalize backup. Never replace `host.key` during this rollback.

## Agent authorization (ADR 0004)

Every poll request the agent sends to the management server is cryptographically
signed with a per-host Ed25519 keypair that is generated at enrollment time and
bound to the host row server-side. The fingerprint of `host.crt` identifies the
host; the signature proves the agent still holds the matching private key. See
[`docs/adr/0004-agent-authorization.md`](adr/0004-agent-authorization.md) for the
decision history.

### Keys on disk

After a successful enrollment two private keys exist on the host, both mode `0600`. They live in **separate directories** because they belong to separate processes (#88):

| Path | Owner | Purpose |
|---|---|---|
| `/etc/nebula/host.key` | Nebula | X25519 private key used by Nebula for the Noise handshake between peers. |
| `/etc/nebula-agent/host.signing.key` | agent | Ed25519 private key used only by the agent to sign poll requests. Never seen by Nebula. |

The two keys share lifetime — force-rotate and re-enroll regenerate both together. The Ed25519 key exists because X25519 (the curve of `host.crt`) is a DH scheme that cannot sign arbitrary messages.

During a server-driven rekey, the server seals the one-use enrollment token to the X25519 public key in the current host certificate and returns it as `enrollment_token_encrypted`. The agent opens it with the current `host.key` before re-enrolling. The Ed25519 poll key alone cannot recover this token. New agents still accept plaintext tokens from older servers; upgraded servers never return plaintext rekey tokens. Upgrade agents before the management server so pending rekeys continue unattended.

If both private keys are compromised, use an operator-issued `/reenroll` token delivered outside the poll channel. An unattended rekey cannot evict an attacker who possesses the current `host.key`.

### Headers on every poll

Every `GET /api/v1/agent/updates` and config acknowledgement carries four headers:

| Header | Value |
|---|---|
| `X-Nebula-Fingerprint` | `cert.Fingerprint(host.crt)` (SHA-256 of the cert PEM). |
| `X-Nebula-Timestamp` | RFC3339 UTC, e.g. `2026-05-13T08:30:00Z`. |
| `X-Nebula-Nonce` | 16 random bytes, base64-encoded. |
| `X-Nebula-Signature` | Ed25519 signature, base64-encoded, over the canonical string below. |

The canonical string is:

```
METHOD || "\n" || PATH || "\n" || HOST_HEADER || "\n" || TIMESTAMP || "\n" || NONCE
```

The server enforces:

- All four headers present. Missing → `400 missing_signature`.
- Fingerprint resolves to a live host row, or its `prev_cert_fingerprint`
  during a rotation overlap window. Otherwise → `401 unknown_fingerprint`.
  If the fingerprint is on the blocklist (host was deleted), the server
  returns `410 gone` instead (see below).
- Signature verifies against `host.signing_pub_pem` stored at enrollment.
  Otherwise → `401 bad_signature`.
- Timestamp within ±5 minutes of server time. Otherwise → `401 timestamp_skew`.
- `(host_id, nonce)` not seen in the last 10 minutes by this server process.
  Otherwise → `401 replayed_nonce`.

Only denials after proof of possession and nonce admission write a
`host.auth.failed` audit entry. Rejected proofs do not write audit rows.

Clock skew is a real operational concern. Run `chronyd` / `systemd-timesyncd` on
every host; the ±5 min window will absorb routine drift but not an unset RTC.

### Revocation signals

- **`403 revoked`** — the host's status is `blocked` (e.g. the operator clicked
  *Block* in the UI). Response body:

  ```json
  {"reason": "revoked", "message": "...", "blocked_at": "2026-05-13T08:30:00Z"}
  ```

- **`410 gone`** — the host row no longer exists but its fingerprint still
  appears in the blocklist (the row was deleted server-side). Response body:

  ```json
  {"reason": "gone", "message": "...", "deleted_at": "2026-05-13T08:30:00Z"}
  ```

In both cases the agent logs at ERROR, stops the poll loop, and exits with
status 0 so systemd does **not** auto-restart it into the same denied state.
To re-attach the host: create a new host record on the server (or use
`/api/v1/hosts/{id}/reenroll`) and follow the [enrollment steps](#enrollment)
with the fresh token in a private file.

### Cert rotation overlap window

When the server auto-renews a host certificate inside `handleAgentUpdates`,
the previous fingerprint is parked in `hosts.prev_cert_fingerprint`. The
poll handler accepts either fingerprint for ~2 × `poll_interval` so the
race between the server-side cert update and the agent's atomic on-disk
write does not lock the agent out. The slot clears as soon as the agent
comes back with the new fingerprint, or after the wall-clock window
expires — whichever happens first.

### Operator endpoints

| Endpoint | Effect |
|---|---|
| `POST /api/v1/hosts/{id}/enrollment-token` | Mints a fresh single-use enrollment token bound to the existing host row. Previous active tokens are invalidated. Audit: `host.reenroll.requested` with `details=regenerate-token: <name>`. |
| `POST /api/v1/hosts/{id}/reenroll` | Same mechanics as the previous endpoint; exposed as a discrete route so UIs can present "re-enroll" (lost keys) as a distinct intent. Audit: `host.reenroll.requested` with `details=reenroll: <name>`. |
| `POST /api/v1/hosts/{id}/rotate-cert?new_key=false` | Re-signs the existing public key immediately. Returns the new cert + CA in the response body. Audit: `host.rotate-cert.requested` with `details=new_key=false`. |
| `POST /api/v1/hosts/{id}/rotate-cert?new_key=true` | Sets `pending_rekey` on the host row. The next poll response carries `rekey_required: true` plus `enrollment_token_encrypted`, a single-use token sealed to the current Nebula public key. The agent opens it with `host.key`, regenerates both keypairs and re-enrolls. A second concurrent call answers `409`. Audit: `host.rotate-cert.requested` with `details=new_key=true`. |

An operator-issued token supersedes any automatic offer. Until that manual
token is used or expires, polls omit the rekey offer even if `pending_rekey`
is set. If the token expires, automatic offers resume on the next poll.
See [manual recovery](server.md#re-enrolling-an-agent). Polls also omit the offer
while the network's firewall policy cannot be rendered, because the enrollment
would be refused.

`enrollment_token.ttl` is configurable: a per-network override sits in
`network_config["enrollment_token_ttl"]`; the server-wide default lives in
`enrollment_token_ttl` in `server.yml` (default `24h`).

### Audit reason codes

New `host.auth.failed` entries carry one of the following reason codes in the
`details` column. Older entries may still contain pre-admission failure codes.

| Reason | Cause |
|---|---|
| `unknown_fingerprint` | A verified request used a previous fingerprint after the rotation overlap expired. |
| `revoked` | Host is in `blocked` state — 403 was returned. |
| `import_canceled` | A verified request matched a canceled mesh import — 410 was returned. |

## How updates work

Each `poll_interval` the agent:

1. Sends `GET /api/v1/agent/updates` with the four `X-Nebula-*` PoP headers
   described in [Agent authorization](#agent-authorization-adr-0004). The
   server verifies the signature and the timestamp / nonce before answering.
2. The server replies with `304 Not Modified` if nothing changed (cheap), or the
   current `config.yml`, `host.crt`, and `ca.crt`.
3. Each file the server returned is written **atomically**: the agent writes to a
   sibling temp file with the same permissions, calls `fsync(2)`, then `rename(2)`s
   into place. A crash mid-write leaves either the old or the new file — never a
   half-written one.
4. If any file changed, the agent triggers a reload: with
   `nebula_reload_command` set it runs that command through the system shell;
   otherwise, with `nebula_pid_file` set, it reads the PID and sends `SIGHUP`,
   prompting Nebula to reload without dropping tunnels.
5. For agents advertising `config_ack_v1`, the server keeps the delivered
   `config_version` pending. After validation, atomic write, and successful
   reload delivery (command or `SIGHUP`), the agent sends a signed
   `POST /api/v1/agent/config-ack/<version>`. Without a configured reload, the ack
   means only that the config was validated and written. It does not prove that
   Nebula accepted the reload or that the tunnel is healthy. Until the ack is
   committed, later polls receive the newest config again; duplicate ack
   requests are idempotent when signed with a fresh nonce.

Every reply also carries the current blocklist. When it comes without a config,
for example because the network's firewall policy cannot be rendered, the agent
adds the fingerprints that its `config.yml` lacks to `pki.blocklist`, changes
nothing else and reloads Nebula. It never removes an entry this way. A reload that
fails, or that an agent restart interrupts, is retried on the next poll: the file
`nebula-revocation-reload-pending` in `data_dir` marks it until it succeeds.
Agents from earlier releases ignore that list and only receive revocations inside
a config, so upgrade them with the server.

Certificate renewal is part of this same flow: when the server signs a new cert for
the host (e.g. because the previous one is within its 30-day expiry window), the
agent picks it up on the next poll.

### Lighthouse and relay routing is automatic

Operators no longer wire lighthouse IPs into every peer host. The server resolves
the network's currently enrolled `role: lighthouse` hosts (excluding `pending`
and `blocked` ones) and embeds them in each peer's rendered `config.yml` under
`static_host_map` and `lighthouse.hosts`. When a lighthouse is added, blocked,
or deleted, the server bumps the network's `config_version`; each peer's next
agent poll observes the version change and receives an updated `config.yml` in
the same response — no manual reconfiguration required.

Lighthouses receive the same `static_host_map` entries for every other
lighthouse in the network, so one lighthouse can open a tunnel to another
without waiting for it to connect first. A lighthouse never lists its own
addresses there, and its `lighthouse.hosts` stays empty: lighthouses do not
query each other.

`advanced.extra_endpoints` lists further underlay addresses of a lighthouse.
Peers render them after `public_ip:listen_port` in the same `static_host_map`
entry, and Nebula tries every address there when it builds a tunnel. Use it
for a lighthouse behind NAT whose LAN has other Nebula hosts: they reach the
public address only if the router hairpins their packets, and even then the
replies are lost when the lighthouse routes them back by another path, for
example through a second interface on the router's own subnet. With the LAN
address listed, those hosts reach the lighthouse directly, and peers elsewhere
fail over to the public address. Changing a lighthouse's `public_ip`,
`listen_port` or `extra_endpoints` bumps the network's `config_version`, so
every peer picks up the new `static_host_map` on its next poll.

The server resolves enrolled `role: relay` hosts and writes their overlay
addresses to `relay.relays`. It excludes pending, importing and blocked relays.

A relay's own config lists its `public_ip:listen_port` in
`lighthouse.advertise_addrs`, so the lighthouses hand that address to peers
along with the ones they discover. A relay behind NAT needs it: the lighthouses
only see the port the router picked for the relay's outgoing traffic, and peers
that dial that port never reach it. Forward `listen_port` (UDP) to the relay on
the router.

Upgrading the server advances the network configuration version once for
networks with an existing managed standalone relay that has `public_ip` and
`listen_port`: the relay's next agent poll receives `lighthouse.advertise_addrs`
automatically. Other agents in the same network may re-fetch unchanged YAML;
hosts in unrelated networks keep their configured versions, and networks
without such a relay (including ones with only ordinary or combined
`lighthouse+relay` hosts) do not move. A delayed acknowledgement of the
previous version cannot mark the relay current. No operator action is needed
beyond the existing UDP port-forward to the relay.

Use `role: lighthouse+relay` when one Nebula instance should perform both
duties. The server enables `lighthouse.am_lighthouse` and `relay.am_relay` in
that host's config, and advertises the host to peers as both a lighthouse and a
relay. Like the individual infrastructure roles, the combined role requires
`public_ip` and `listen_port`.

The OpenAPI `Host.role` and `CreateHostRequest.role` enums now include
`lighthouse+relay`. JSON clients that treat `role` as an arbitrary string
remain compatible. Clients generated with a closed enum, or clients with
exhaustive switches over the previous values, must add the new value before
creating or decoding combined-role hosts.

## Troubleshooting

### `unknown command "…"` / the agent never contacts the server

A mistyped subcommand — `nebula-agent enrool --server URL --token-file PATH` — is now
rejected with a usage error. Older builds fell through to the daemon path,
where Go's flag parser stops at the first bare word and silently dropped
the bootstrap flags; the agent then parked in standby and never issued an
enrollment request. If a host "cannot enroll" but the server logs show no
`POST /api/v1/enroll` at all, check the command line before suspecting the
server. The same rule now applies to a stray operand between flags
(`unexpected argument "…" after flags`).

### `dial tcp ...: connect: connection refused`

The host cannot reach the management server's `server_url`. Verify with
`curl -v <server_url>/healthz` from the host and check firewall / DNS.

### `401 unauthorized` after enroll

Read the `error` field of the response — it carries one of the structured
reason codes (`bad_signature`, `unknown_fingerprint`, `timestamp_skew`,
`replayed_nonce`). A rejected proof does not write a server audit entry.
Common causes:

- `timestamp_skew` — host clock is wrong; install `chronyd` or
  `systemd-timesyncd`.
- `bad_signature` — `host.signing.key` was rotated out from under the agent
  (e.g. someone copied an old `data_dir` over the new one). Re-enroll.
- `unknown_fingerprint` — `host.crt` no longer matches any host row.
  Re-enroll the host (see [Re-enroll the same host](#re-enroll-the-same-host)).

### `cannot read certificate fingerprint`

`nebula-agent` was launched on a host with no `host.crt`. Use `--token-file`
to enroll, or check that `data_dir/host.crt` exists (the path in `agent.yml`).

### Nebula keeps using the old config

No reload is configured, or the one that is configured is failing.

- Neither `nebula_reload_command` nor `nebula_pid_file` is set, or the PID file
  is empty / points at a dead PID. Set one correctly, or restart
  `nebula.service` manually after each update.
- `journalctl -u nebula-agent` shows `failed to reload nebula`. The `via=`
  field names the mechanism that failed (`nebula_reload_command` or
  `sighup`). The quoted
  command output (up to 8 KiB) says why. Until it succeeds the agent does not
  acknowledge the config version, so it retries every poll — a steady stream of
  identical warnings means the hook itself is broken, not the config.
- The warning is `timed out after 30s`. The hook did not finish in its budget;
  the agent killed its whole process group and will retry. Reach for
  `systemctl reload nebula` over anything that blocks on a full restart.
- The agent keeps restarting alongside Nebula. The reload command is taking the
  agent down with it — see [Reload command contract](#reload-command-contract).

### `permission denied: /etc/nebula/host.key`

The agent or Nebula are running as a non-root user without access to the data
directory. Either run them as root, or `chgrp` the directory to a shared group
(e.g. `nebula`) and set permissions to `0750` / files to `0640`.

### Tracing the agent

The agent logs to stderr; with systemd that means `journalctl -u nebula-agent`.
Increase verbosity by passing `--log-level debug` to `run`. Every successful poll
emits a `polling` line; every applied change emits an `applied` line listing the
affected files.

## Upgrading

1. Replace the binary in place — `apt install ./nebula-agent_<version>_linux_<arch>.deb`
   (or `dnf install ./…rpm`) for a packaged install, or
   `install -m 0755 nebula-agent <path from the unit's ExecStart>` for an
   archive install. Installing to a different directory than the running
   service leaves the old binary in place and the upgrade silently does
   nothing.
2. `systemctl restart nebula-agent.service`.
3. Watch `journalctl -u nebula-agent -f` to confirm it polls successfully.

The agent is stateless apart from `data_dir`, so rolling upgrades are safe. The
file format under `data_dir` has been stable since v0.1.0.

## Removing or re-enrolling a host

### Remove from the server side

`nebula-mgmt host delete --id <host-id>` (or via the UI). The host's certificate
fingerprint is added to the blocklist, so the agent's next poll returns
`410 gone`.
Stop and remove `nebula-agent.service`, then delete `/etc/nebula` to clear secrets.

### Re-enroll the same host

Useful after the host's keys are believed compromised. Two flavours:

1. **Preserve the host row** (recommended — keeps the IP allocation, group
   membership, audit history). On the server:

   ```sh
   curl -X POST -H "Authorization: Bearer $API_KEY" \
     https://mgmt.example.com:8080/api/v1/hosts/<host-id>/reenroll
   # returns {"token": "...", "expires_at": "..."}
   ```

   On the host, put the fresh token in a private file as in [Enrollment](#enrollment):

   ```sh
   sudo rm /etc/nebula/{host.crt,host.key,ca.crt,config.yml} \
           /etc/nebula-agent/host.signing.key /etc/nebula-agent/agent.yml
   sudo nebula-agent enroll --server https://mgmt.example.com:8080 --token-file /run/nebula-enroll.token
   sudo rm /run/nebula-enroll.token
   ```

   The running daemon (still in poll loop or already in idle-standby after
   the deletions) picks up the new artefacts within ~10 s.

2. **Server-driven force-rotate** (no operator action on the host). On the
   server:

   ```sh
   curl -X POST -H "Authorization: Bearer $API_KEY" \
     "https://mgmt.example.com:8080/api/v1/hosts/<host-id>/rotate-cert?new_key=true"
   ```

   The next poll response carries `rekey_required: true` plus a fresh token
   sealed to the current Nebula public key. The agent opens it with `host.key`,
   generates both keypairs, calls `/api/v1/enroll`, and writes the
   CA, certificate, key and config to the paths in its current AgentProfile.
   Imported custom paths stay in place; rekey does not migrate them into
   `data_dir`. The agent checks every destination directory before consuming
   the single-use token, then writes the files individually.

   When a reload is configured, the agent triggers it after all writes and
   before acknowledging the config version: `nebula_reload_command` if set,
   otherwise `SIGHUP` to `nebula_pid_file`. A failing command or signal leaves
   the version pending; the next signed poll returns the current config again.
   With neither configured, management re-enrollment and acknowledgement
   complete, and you must restart Nebula to load the new identity.

3. **Hard reset** (last resort, churns the host row). `host delete` the
   old record on the server and create a new one; agent steps as in
   option 1.

## Security notes

- **Key file permissions.** Both `host.key` and `host.signing.key` are written
  with mode `0600`. Make sure the parent `data_dir` is not group- or
  world-readable. Leaking `host.signing.key` lets an attacker poll on behalf
  of the host until the operator either blocks it (`/block`) or force-rotates
  it (`/rotate-cert?new_key=true`).
- **TLS.** Set `server_url` to `https://…` in production. The agent uses the
  system trust store; if the management server uses a private CA, install the
  CA cert into the system trust store on every host.
- **Enrollment token handling.** Tokens are single-use and short-lived but should
  still be treated as secrets in transit. Prefer SSH or a configuration-management
  channel; never log them to disk.
- **Agent process privileges.** The supplied systemd unit runs as root because the
  default config writes to `/etc/nebula` and signals `nebula.service`. If you tighten
  this (group write + `CAP_KILL`), keep the `SystemCallFilter` and
  `ProtectSystem=strict` lines.
- **No outbound calls except to the management server.** The agent does not phone
  home anywhere else; you can lock its egress to that single endpoint in your
  firewall.
