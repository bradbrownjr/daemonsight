---
title: Words used here
short: Words
summary: What the app and these pages mean by them.
---
## DaemonSight's own words

Hub
:   The part with the web pages. It collects from all your systems and usually runs as a container.

Collector
:   The small program on a Linux host that reads it and sends what it found to the hub.

System
:   Anything the hub shows: a Linux host, an Unraid server, a firewall, a UniFi controller, or GitHub.

Finding
:   Something that needs a decision or a fix, such as an open port or a waiting update. It goes away by itself when it's fixed. [Work through findings](/use/findings/)

Repeated problem
:   Log lines that say the same thing, counted as one. [Fix your first problem](/start/first-problem/)

Severity
:   How soon to look at it: Critical, High, Medium, Low or Info. For a known hole it follows the date: 3 days is Critical, 14 days High, 60 days Medium, and the next upgrade Low.

Expected, Accepted, Unexpected, Changed
:   Where a finding or a port stands. Expected is listed in the config file. Accepted has your note. Unexpected needs a look. Changed was accepted, but is no longer the same.

Exposure
:   What the internet can reach, and through which rule or port forward.

Channel
:   One place alerts go to, with its own rules. [Get alerts](/use/alerts/)

Digest
:   One message a day, week or month with what changed.

## Holes and how they are ranked

CVE
:   The public number of one known security hole, such as CVE-2014-0160.

Known exploited (KEV)
:   On CISA's list of holes that are already being used in attacks. CISA is the US agency for cyber security.

EPSS
:   An estimate of how likely a hole is to be used in an attack in the next 30 days, from 0 to 1. It comes from FIRST, an association of security teams.

Automatable
:   An attacker can use the hole on many systems without doing each by hand.

BOD 26-04
:   CISA's rules for how fast US government systems must be fixed. DaemonSight uses its table to set the date on a finding.

## Logs and services

Syslog
:   The usual way for a device to send its log over the network. [Anything that sends syslog](/connect/syslog/)

Journal
:   The log that systemd keeps on a Linux host.

Service, unit
:   A program that systemd starts and watches. Its name ends in `.service`.

DNS lookup
:   A device asking for the address behind a name. The list of lookups shows what your devices try to reach.

## Network

Port
:   The number a program listens on. `443/tcp` is HTTPS.

Loopback
:   The address `127.0.0.1`. What listens only there can't be reached from another machine.

Port forward
:   A rule in your router or firewall that sends a port from the internet to a machine at home.

Pass rule
:   A firewall rule that lets traffic in.

Reverse proxy, upstream
:   The proxy, such as Caddy, takes in the visitors of a site and hands them to the program behind it. That program is the upstream.

Fingerprint
:   A short number that identifies a certificate or a key. If two fingerprints match, it's the same one.

## Bans

fail2ban
:   A program that reads logs and blocks an address after too many failed tries. A jail is its rule for one service.

CrowdSec
:   Does the same, and shares a list of bad addresses among its users. It only decides. A bouncer does the blocking.
