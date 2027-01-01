# DaemonSight features

What each part does. For the plan and the data model see [DESIGN.md](DESIGN.md); for
setup see [INSTALL.md](INSTALL.md); for how it protects the hosts it runs on see
[SECURITY.md](../SECURITY.md).

## Hosts and collectors

- **What a collector reads.** System health, systemd services (over D-Bus),
  listening sockets, Docker, Caddy, fail2ban, the firewall and pending package
  updates. A small root collector writes snapshots; the web UI runs unprivileged
  and only reads them.
- **Findings link to the row they are about.** A port's panel shows the process
  behind it.
- **Fixes on findings.** A finding with one command to resolve it shows the
  command in a block with a Copy button. Findings with no single command, such
  as an exposed port, are decisions.
- **Per-host report.** `/h/<host>/report` (or `/report` on a single host) puts
  the open findings in order: install updates, restart services, reboot,
  automatic updates, then the rest. Each step has its commands merged and a Copy
  button. Copy it as text, download it as Markdown, or print it.

## Exposure

- **What the internet can reach.** The Exposure page checks listening sockets
  against the firewall rules, Docker's published ports and port forwards. The
  Routes page shows Caddy sites and whether their upstreams answer.
- **Seen from outside (Shodan).** Off by default. The hub can ask Shodan what
  the internet sees of each host's public addresses, once a day, sending only the
  IP address. Choose the source on the Settings page: InternetDB (free, no key,
  non-commercial use only) or the Shodan API with your own key (the route for
  commercial use; Test key shows your plan and credits, and the key is kept in a
  file and never shown again). The page lists each port Shodan sees with a status
  and what DaemonSight knows about it. With the API it also gives each port's
  transport, the software Shodan named and when it last saw it. Findings flag a
  port nobody expected, an expected port Shodan does not see, Shodan's
  compromise tags and CVE guesses, and a refused key. See
  [INSTALL.md](INSTALL.md), "Outside checks".
- **Status labels.** Every list says where each item stands: Unexpected, Accepted,
  Changed (accepted, but what it was about has changed) or Expected (listed in
  `exposure.expected_public`). Only Unexpected and Changed count as needing
  attention. Nothing is hidden: the Exposure page has a Status column on every
  listener and port forward, with a dash for what the internet cannot reach.
- **Accept with a note.** On a hub, an open finding can be accepted with a note.
  It leaves the counts, badges and report steps but stays in the list, in place,
  with an Accepted label and its note. It comes back, labelled Changed and
  counted again, when what you accepted changes, such as a new CVE in the same
  package. It is deleted when the finding resolves. The Overview list has an
  "All" and a "Needs attention" filter, and the report keeps its own Accepted
  section.

## Packages and CVEs

- **Updates.** Pending updates, reboots and services running on old libraries,
  for apt and dnf5.
- **Automatic updates.** The Packages page shows whether unattended-upgrades
  (apt) or dnf5-automatic (Fedora) will install security updates. A low finding
  says how to turn it on.
- **Repositories that stop updating.** apt only warns when one repository fails,
  and its daily job throws the warning away. The hub reports a repository whose
  signing key has expired or that apt hasn't refreshed for 3 days while it
  refreshed the others, and names the packages you have from it.
- **CVE matching on the hub.** Hosts report which packages they have. The hub
  matches them against the Debian security tracker or Canonical's Ubuntu
  OVAL data and rates each CVE with the timelines of CISA BOD 26-04: whether
  the system is reachable from the internet, whether the CVE is on CISA's
  known-exploited list, and CISA's rating of whether an attacker can automate
  it and how bad the impact is. Every finding says its deadline ("Fix within 3
  days", "Fix at the next upgrade") and which CVE sets it. One finding per
  package, and a Vulnerabilities page with the CVEs behind it. Debian, Raspberry Pi OS and Ubuntu hosts get the full list;
  Fedora hosts report their pending security advisories. On Ubuntu, a fix that
  only Ubuntu Pro's ESM archives carry is shown as "Fix needs Ubuntu Pro" and
  is not counted as one `apt upgrade` takes unless the host has Pro on. Hosts
  download nothing and run no scanner.
- **Packages from other repositories.** A vendor's own package (Docker, NodeSource,
  Caddy, a PPA) or a backport isn't covered by Debian's or Ubuntu's CVE data, so
  it isn't compared with it. The Vulnerabilities page lists these as "Not checked", with
  where each came from and any update waiting.

## Containers

- **Docker on a collector host.** Containers, health, restarts and logs, and
  the published ports that bypass the host firewall.
- **Docker images and volumes on Unraid.** Unraid's API does not list them, so
  an optional second container, the Docker reader, reads them from Docker and
  answers the hub. The Docker storage page lists the images and volumes no
  container uses, the build cache, and a guess at where each image came from
  (an old version left by an update, a removed app, its source label, a base
  image), with the `docker` command for each. Findings: old image versions,
  unused images, unused volumes (with a data-loss warning) and a build cache
  over 5 GB. DaemonSight never deletes anything. The reader holds the Docker
  socket, which is root on the server: read [SECURITY.md](../SECURITY.md) first.
- **Container images.** The reader also reads each running image's package list
  (four fixed files, through Docker's container archive call). The Container
  images page shows each image's base OS and whether it still gets security
  updates (finding: images on an end-of-life base). Debian images' packages are
  matched against Debian's security tracker and rated like a host's packages
  (finding: one per image, with the fixable CVEs and the deadline). An image
  counts as exposed when a container publishes a port that the firewall forwards. Alpine images are matched
  against Alpine's security database and Ubuntu images against Canonical's
  OVAL data in the same way; an Ubuntu fix that needs Ubuntu Pro is shown, not
  raised, since an image has no Pro.
- **Container images on a collector host.** A Linux server with a collector gets
  the same checks without a Docker reader: the collector reads each running
  image's OS and package list through the Docker socket (the same four files, GET
  only) and sends it to the hub when it is new or changed. The host's Container
  images page and the findings match the Unraid ones. An image counts as exposed
  when a container publishes a port on a host with a public address, when a
  firewall forward leads to it, or when an internet-facing Caddy site on the host
  proxies to it, even if the port is bound to 127.0.0.1. Images no running
  container uses are listed as not read. Switch off with `docker_read_packages = false`.

## Unraid

- **Read over its API.** The hub polls an Unraid server with a Viewer-only API
  key, with no agent on the server. Add it with the + in the header ("Add a
  system"): Test connection shows the server, version, array state and the key's
  roles, and a key that could change anything is refused. Certificates are
  verified, or you pin one after confirming its fingerprint.
- **Pages.** Array and disks, containers grouped by your Docker folders, VMs, and
  notifications with the date and text of every unread alert. Each container shows
  its CPU and memory, sampled for a few seconds every minute; the Overview lists
  the five busiest by CPU and by memory.
- **Containers that disappear.** An Unraid update that fails after removing the old
  container leaves nothing behind that says so. The hub remembers which containers
  were running and reports one that has been gone for 15 minutes (High), with how to put
  it back.
- **Findings.** Full or hot disks, disk errors, a stopped array, an old parity
  check (with what it found, and when one was cancelled), unclean shutdowns
  (counted and dated), one finding for all container updates, a newer Unraid
  release, unread alerts grouped by title, and the UPS. Each finding from the
  hub's own rules has a "What to do" list. Notices DaemonSight already checks
  live (disk usage, temperature, parity checks) are not repeated as findings but
  stay listed on the Notifications page.

## UniFi Network

- **Read over its API.** The hub polls the UniFi Network Integration API with
  one key, no agent. The API has no read-only key and no call that says what a
  key may do, so the key belongs to a local admin with the View Only role and
  DaemonSight sends GET only, to a fixed list of endpoints. Test connection
  says plainly that the key's role cannot be checked.
- **Pages.** Devices (model, firmware, state, how long one has been down),
  devices waiting for adoption, Wi-Fi networks with their security type, the
  controller version, how many clients there are, and on a site with a gateway its
  firewall policies. A Wi-Fi password is never read.
- **Findings.** A firmware update waiting (one finding for all devices), a
  device offline for 2 hours or more (a setting), a device waiting for
  adoption, an open Wi-Fi network that is not a guest portal, WEP or original
  WPA if a controller reports them, and a gateway policy that lets the internet
  in.
- **CVEs.** Compares UniFi OS, UniFi Network, access points, switches and
  gateways with Ubiquiti's CVE records, and says which version fixes them. A
  version the hub can't tell is reported as not checked. UniFi OS Server's
  version is known only in a container on an Unraid system the hub also reads.

## GitHub repositories

- **Vulnerable packages.** The hub reads each repository's open Dependabot alerts and makes one finding per package, ranked by the same CISA
  table as your servers, with the version that fixes it.
- **Exploited flaws first.** One on CISA's exploited list is always High or Critical, even in a development-only package.
- **Failures are visible.** A refused token, a repository with alerts turned off and a rate limit each say so. None of them looks like "no alerts".
- **Reminders.** A High finding 14 days before the token expires, and one that names repositories you haven't added.
- **Least privilege.** A fine-grained token that can read alerts and repository names, and two kinds of request, both GET.

## Your home address

- **An alert when a host bans you.** Give the hub your home's host name or address. Each host checks fail2ban and CrowdSec for bans of it,
  ranges included, and opens a High finding with the exact unban command. DaemonSight never unbans anything.
- **It follows your address.** A host name is looked up every ten minutes over HTTPS, so your own network's DNS can't answer with a private
  address. You are told when lookups keep failing, or when the name doesn't match your OPNsense firewall.
- **A message from the host itself.** A host that bans your home can't reach a hub there. It can tell you directly through an Ntfy, Slack or
  Discord channel you allow for that.
- **Before it happens.** A Medium finding when your address isn't on fail2ban's `ignoreip` or a CrowdSec allowlist, or an old one is.
- **History.** Every ban of your home address stays on the host's Bans page.

## fail2ban and CrowdSec on your hosts

- **Current bans in one table.** The Bans page lists what fail2ban and CrowdSec are banning, with the jail or scenario and when each ban ends.
- **Told when one stops.** A High finding when fail2ban, CrowdSec or its firewall bouncer is installed but not running, with the command that
  starts it. Medium when someone turned it off.
- **CrowdSec that blocks nothing.** CrowdSec only decides who to ban. You are told when it has no bouncer, when its bouncers stop asking for
  bans, and when a firewall reload has wiped the bouncer's rules.

## Who can get in

- **The SSH settings really in effect.** An included file can overrule the main one. You see whether passwords and root sign-in are on, for
  which accounts, and which file and line says so. High when the internet can reach it.
- **Every SSH key, with a name you give it.** The Access page lists which keys open which accounts and when each was last used. Name a key once
  and every host shows the name.
- **New keys and new root rights.** High when an unknown key opens an account that can become root, or when an account gets full sudo.
  What is there on the first read isn't news.
- **Unused keys.** A Low finding for a key that hasn't signed in for 90 days.

## Encryption with an end date

- **NIST's dates, held against what you use.** P-256 and Ed25519 are to be replaced by the end of 2027. DaemonSight shows where SSH, Caddy sites, WireGuard and Tailscale
  use them, in one Low finding per system.
- **What can't wait.** High when SSH still offers DSA or a 1024-bit group, and when Chrome will refuse a site because of its certificate authority.
- **Post-quantum key exchange.** You see which sites and SSH servers have it, and which tunnels have no preshared key.

## Easy to miss

- **Your own services running as root.** High when the internet can reach one, because a flaw in it would hand over the whole host. Programs
  from packages, such as sshd, aren't reported.
- **A port forward that hides a service.** A rule can send a port to another machine while a service here waits on the same port and never
  gets a connection.
- **Packages that automatic updates leave out.** Caddy, Node.js, Docker and others come from their own repositories, which
  unattended-upgrades doesn't install from until you tell it to. The Packages page shows the line to add for each.
- **Logs that only grow.** A log over 500 MB that nothing has rotated for 40 days, containers' logs included.

## OPNsense and CrowdSec

- **Read over its API.** The hub polls an OPNsense firewall with a dedicated
  user's API key and secret, with no agent. OPNsense has no read-only
  privilege, so the hub's client sends GET only and the key's user should hold
  only the listed privileges.
- **Pages.** Pass rules on internet-facing interfaces, port forwards, Caddy
  sites, WireGuard peers, Tailscale, gateways, interfaces and services.
  Interface roles (WAN, LAN, VPN, other) decide what is "internet-facing", and
  you can correct them. A forward that reaches a host also shows on that host's
  Exposure page.
- **CVEs a pending update fixes.** When the firewall offers a new OPNsense
  release, the hub reads the project's own changelog for every release and
  hotfix between the installed and the offered version, rates the CVE ids in it
  with CISA BOD 26-04's table (a firewall always counts as exposed), and shows "Fixes N CVEs (K known
  exploited)" on the Updates card with the release and the changelog line for
  each. The finding gains the count and the worst CVEs, and takes the deadline of the
  worst one. The changelog names many fixes only as
  a FreeBSD or GitHub security advisory. The hub looks each one up once and the
  CVE ids it lists join the ranking, with "via FreeBSD-SA-26:74.ktls" as the
  evidence. An advisory that lists none (or has not been looked up yet) is
  listed as "no CVE published", counted in the title ("fixes 27 CVEs and 2
  other security advisories"), and makes the finding at least Medium, or High
  when GitHub rates it High or Critical. Errata notices and plugin notes are not
  counted. Treat the CVE count as a floor.
- **A release the firewall has not seen.** The hub reads the changelog for every
  OPNsense firewall, not only one with an update pending. When it lists a
  newer release or hotfix in the firewall's series than the firewall runs or
  last saw, and the firewall has not checked for updates in 2 days or more (or
  its check time is missing), it raises a finding such as "26.7.10 is out
  (fixes 25 CVEs and 2 other security advisories); the firewall hasn't checked
  since Nov 18". It names the CVEs
  with the same ranking, tells you how to check now and how to add the
  firmware check to cron, and clears when the firewall checks. The Updates card
  shows the same sentence and CVE table. A major upgrade alone (a newer series)
  gets one line on the card, no finding.
- **Findings.** Pending firmware, a gateway down or lossy, a WireGuard peer that
  has not connected for a day or an instance with no peer, any-to-any and
  floating pass rules, forwards with no port, forwards and Caddy sites pointing
  at a host where nothing listens, a stopped service, and a full disk or hot
  sensor.
- **CrowdSec bans.** An optional read of CrowdSec's Local API on the firewall,
  with a bouncer key that can only read. DaemonSight asks about the firewall's
  own addresses and networks, every host the hub knows and a never-ban list you
  keep. It opens a High finding, with the command that ends it, when CrowdSec
  bans one of them. The Firewall page has a CrowdSec card with each address
  checked and the local bans by scenario.

## Hub

- **One page for every host.** The hub is a container image (with an Unraid
  template). Each host's collector uploads to it over HTTPS.
- **Host management in the web UI.** Every row of the Hosts table has a
  Manage button. A Linux host's page shows its version with Update now, and
  replaces its upload token, revokes it or removes it and its stored data,
  each behind a confirmation. Add a Linux host shows the token once with the
  command that installs it. The command line (`hub add-host`, `update`,
  `revoke`, `uninstall`) stays as an alternative.
- **Uninstall from the hub.** Remove from hub can uninstall the collector on
  the host first, like an RMM tool: the host is told with its next upload,
  runs `daemonsight uninstall`, and the hub then removes it and its data. Cancel
  or Remove anyway while it waits. A host can lock itself against this with
  `allow_remote_uninstall = false`. `daemonsight uninstall --yes` does the
  same by hand, and `daemonsight status` shows when the hub refuses a host's
  token.
- **Updates from the hub.** The Hosts page, or `daemonsight hub update`, moves
  hosts to the hub's own commit. A host can turn this off.
- **Retention and backups.** Retention sets how long history stays. Scheduled
  backups and `daemonsight restore` cover the database, config and secrets.

## Alerts and digests

- **Alerts and digests to Ntfy, Slack, Discord and email.** Add any number of channels on the Settings page. Each
  picks its severities (Critical and High by default) and whether it gets alerts at once, a daily, weekly or monthly
  digest, or both. An alert goes out when a finding opens, gets worse, is about to pass its CISA BOD 26-04 deadline or
  has passed it, and optionally when it resolves; what one poll finds arrives as one message. Accepted findings never
  alert. Every message names DaemonSight, its version and the hub's address, and links to the finding. Secrets are
  kept in files and never shown again; failed sends are retried for a day. See
  [INSTALL.md](INSTALL.md#alerts-and-digests).

## Navigation and UI

- **Logs in one place.** The hub can receive syslog and take the journals of
  hosts with a collector. The Logs page searches all of them by text, system,
  kind, level and period, and shows what every system logged around one line.
  Each system's page says whether its logs are kept and how to make it send
  them. A device that starts sending is asked about once. Off until you switch
  it on.
- **Charts that lead to the lines.** The Logs page shows lines, errors and
  warnings over time, the problems that repeat, and the busiest ports, lookups
  and programs. Choose a bar or a row and everything below shows only that.
- **Usage.** CPU, memory, disk and network of every system over two days, a week,
  a month or a year, side by side or one system at a time. For each busy time it
  names what changed then and what used the most: the services and programs on a
  Linux host, the containers on Unraid. Programs that ran for a moment are
  counted too, and a service's files in memory are told apart from its programs.
  Only names are collected, never command lines. A Linux container reports what
  it uses itself, not what its server does.
- **History.** Open findings over time by severity, findings that keep coming
  back, and bans, restarts, new ports and systems that did not answer. Choose a
  bar to see what happened that day, or a finding to see each time it was open
  and the log lines around it.
- **What it means, and what to do.** Repeated problems in the logs are explained
  with steps and a link to the source, such as why a site answers 502. A message
  without an explanation gets a web search with your names and addresses left
  out. Findings have steps or the command that fixes them.
- **Mark resolved.** A log problem you fixed leaves the list until it happens
  again. Then it is back on top, marked Back.
- **Devices by name.** The names, MACs and makers of the devices on your network
  come from OPNsense's DHCP leases and ARP table and from UniFi. They stand
  beside the addresses in the logs and in findings.
- **Logs in words.** Firewall, DNS, web, SSH and system lines are shown as plain
  sentences that refresh by themselves, with the raw line one click away.
- **Suspicious devices.** A finding when a device at home tries to reach an address
  on CrowdSec's list, or keeps failing to sign in to your systems.
- **CrowdSec's bans, kept.** By type and by address, for as long as the logs.
- **Lookups of known-bad names.** The firewall's DNS log is compared with
  public lists of malware domains and mining pools, on the hub.
- **Section menus.** Each page with sections has a section menu in its tab. The
  Hosts menu lists every host, A to Z, with its status. On a phone, one menu
  button opens the whole list of pages.
- **Settings page and account menu.** The button at the right of the header
  opens one menu with Settings, the theme (Light, Dark or Auto), "Hide empty
  sections" and Log out. On a hub the Settings page (in tabs: General, Security checks, Systems, Notifications, Changes) changes the outside view,
  CVE checks, retention, backups and remote polling without a restart. Each
  setting shows whether it comes from the Default, the Config file or "Set
  here", and can be reset. What controls login or where the server listens stays
  in the config file. On a host without a hub the page shows the running values
  read-only. See [INSTALL.md](INSTALL.md#the-settings-page).
- **Layout rules.** [UI.md](UI.md).

## How it compares

DaemonSight checks one question: what is exposed or out of date, and what do I do about it. Other tools answer different ones.

| | Metrics and uptime monitors (Netdata, Uptime Kuma) | SIEMs and host agents (Wazuh) | DaemonSight |
|---|---|---|---|
| Main job | Health, load, availability | Log analysis, intrusion detection, compliance | Exposure, patching and change findings |
| Needs an agent on every system | Often | Yes | A collector on Linux hosts only; none on Unraid, OPNsense or UniFi |
| Cross-checks (a public port with no firewall rule or jail, a route with a dead upstream) | No | Not as one finding | Yes |
| Logs and alerts | Yes | Yes | Alerts and digests to Ntfy, Slack, Discord and email; syslog and journals, with search |

It does not scan networks or act on a server: it never changes anything it reads.
