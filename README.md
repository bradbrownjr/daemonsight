<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark-256.png">
    <img src="assets/logo-256.png" alt="DaemonSight logo, a horned guardian face" width="180">
  </picture>
</p>

<h1 align="center">DaemonSight</h1>

<p align="center"><strong>Logs you can understand, and guidance on how to fix what they show</strong></p>

<p align="center"><a href="https://daemonsight.us">Website and user guide</a> · <a href="https://daemonsight.us/start/">Start here</a> · <a href="https://daemonsight.us/fix/">Fix a problem</a></p>

<p align="center">
  <a href="https://github.com/bradbrownjr/daemonsight/actions/workflows/image.yml"><img src="https://github.com/bradbrownjr/daemonsight/actions/workflows/image.yml/badge.svg" alt="Hub image build status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/bradbrownjr/daemonsight" alt="MIT license"></a>
</p>

<p align="center">
  <img src="docs/images/hosts.png" alt="DaemonSight Hosts page in the dark theme: a self-hosted server monitoring dashboard listing a VPS, a mail host, a workstation, an Unraid server and an OPNsense firewall with their security findings" width="900">
</p>

---

## What it is

DaemonSight collects the logs of your servers, firewall and containers in one
place, says in plain words what a problem means, and lists the steps to fix it.
It is self-hosted, for home-lab and small-business admins who run a VPS, Docker
hosts, Unraid, an OPNsense firewall or UniFi Wi-Fi.

It also finds what isn't in a log yet: what the internet can reach, which
packages and container images have known CVEs, who can get in, and what changed.

**Who it is for:** one person or a small team that runs its own servers and wants
one list of what to fix, without a SIEM.

## Why DaemonSight

- Repeated errors count as one problem, with what it means, what to do and where that comes from. Mark it resolved, and it comes back only if it happens again.
- One place for findings across all your hosts, each with the command that fixes it.
- What the internet can actually reach: listening ports, Caddy routes, port forwards and, if you turn it on, Shodan.
- Every update finding gets a deadline from CISA BOD 26-04 (exposure, KEV, SSVC), not a CVSS score.
- Read-only and least-privilege by design: a Viewer-only key for Unraid, GET-only calls to OPNsense, UniFi and GitHub.
- No agent on Unraid, OPNsense or UniFi; the hub reads their APIs.
- Accepted findings stay visible with a label, and come back if what you accepted changes.
- Alerts and digests to Ntfy, Slack, Discord or email, with each finding's deadline and a link to it.

## What it monitors

| Area | What it reads |
|------|---------------|
| Host health and services | psutil, systemd over D-Bus |
| Exposure | Listening ports, nftables rules, Caddy admin API, fail2ban |
| Containers | Docker socket; on Unraid, a small read-only Docker reader |
| Host package CVEs | Debian security tracker and Canonical's Ubuntu OVAL data, CISA KEV and SSVC ratings, EPSS; Fedora advisories |
| Container image CVEs | Debian, Alpine and Ubuntu images, from the package lists the collector or the Unraid Docker reader reads out of running containers |
| Unraid | GraphQL API, Viewer-only key |
| OPNsense and CrowdSec | REST API, GET only, and the project's changelog, with the FreeBSD and GitHub advisories it names, for the CVEs a pending update fixes; CrowdSec Local API, read-only key |
| UniFi Network | Integration API, GET only, with a View Only admin's key: devices, firmware updates, Wi-Fi security, and names for the devices in your logs |
| GitHub | REST API, GET only, with a fine-grained token: open Dependabot alerts of the repositories you list |
| Encryption | SSH, Caddy sites, WireGuard and Tailscale, held against the dates NIST sets for replacing older algorithms |
| Logs | Syslog sent to the hub and the journals of your hosts, with search, charts, repeated problems and what to do about them |
| Ask AI | Off by default: a log problem or finding, explained by Claude, OpenAI, Gemini or your own Ollama, and a chat about everything the hub found. Documented guidance comes first, you see the exact text before it is sent, and names and addresses are taken out |
| Usage | CPU, memory, disk and network of every system for up to a year, and which services, programs or containers were behind the busy times |
| History | Findings over time, the ones that keep coming back, and what changed each day |
| Seen from outside | Shodan InternetDB or API (off by default) |
| Alerts and digests | Sent by the hub to Ntfy, Slack, Discord and email: findings that open, get worse, near or pass their deadline, or resolve |

Details, and how it differs from general monitors and SIEMs: [docs/FEATURES.md](docs/FEATURES.md).

## Screenshots

Sample data only: made-up hosts, example.com and documentation addresses.

![DaemonSight Overview for a Linux VPS: CPU, memory and disk gauges, then security findings in severity order, such as a Docker port published on all interfaces, with the fix command](docs/images/overview.png)

A collector host's Overview. Findings come first, worst at the top, with the fix a click away.

![Docker container image security page for an Unraid server: base OS, end-of-life status and fixable CVEs ranked by known exploitation](docs/images/unraid-images.png)

Container images on an Unraid server: each image's base OS, how long it is supported and which CVEs an update fixes.

<img src="docs/images/phone.png" alt="DaemonSight on a phone: a compact header and one menu listing every page of the server monitoring dashboard" width="300">

On a phone, the header is two rows and one menu lists every page.

The pictures are remade by CI when the web UI changes ([how](docs/DESIGN.md#screenshots)).

## Install

Two parts: a hub that shows every host, and a collector on each Debian, Ubuntu
or Fedora host.

- **Hub:** a container image (`ghcr.io/bradbrownjr/daemonsight`), with an Unraid template.
- **Collector:** `sudo ./install.sh` on the host, then `sudo daemonsight set-password`. The UI listens on `127.0.0.1:8466`.
- **Remove a collector:** `sudo daemonsight uninstall --yes` on the host, or **Remove from hub** with "Uninstall the collector first" in the hub's web UI.

Steps, options, reverse proxies, updating and removal: [docs/INSTALL.md](docs/INSTALL.md).

## Documentation

- [Install](docs/INSTALL.md): install, hub, settings, updating, removal
- [Features](docs/FEATURES.md): what each part does
- [Design](docs/DESIGN.md): architecture, data model and the [phases](docs/DESIGN.md#phases) (roadmap)
- [UI standards](docs/UI.md): layout, wording and how pages are checked
- [Security](SECURITY.md): how it protects the hosts it runs on

## Status

In daily use at version 0.1, and it changes often. Logs with guidance, usage and history charts, package and container image CVEs, and alerts are built. Scheduled reports, a `.deb` package and a Windows agent are planned: see the [phases](docs/DESIGN.md#phases).

## Security

How DaemonSight protects the hosts it runs on, and how to report a vulnerability: [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).

Portions of this project were developed with AI assistance (Claude).
