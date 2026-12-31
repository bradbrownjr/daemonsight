---
title: Start here
short: Overview
summary: From nothing to your first fixed problem, in four short steps.
---
DaemonSight has two parts.

- **The hub** is one container on a machine that is always on. It keeps the logs, checks what comes in, and shows you the pages.
- **A collector** is a small service on each Linux host. It reads that host and sends what it finds to the hub.

Unraid, OPNsense, UniFi and GitHub need no collector. The hub reads them over their own API with a key you make for it. Anything that can send syslog can send its logs to the hub.

This is where it ends up: every system on one page, with what needs fixing.

![The Hosts page with a firewall, GitHub, a mail server, an Unraid server, a web server and a workstation, and the findings of each.](/hosts.png)

Do these in order:

1. [Install the hub](/start/install-the-hub/)
2. [Add your first system](/start/add-a-system/)
3. [Send logs to it](/start/send-logs/)
4. [Fix your first problem](/start/first-problem/)

DaemonSight is at version 0.1 and changes often. It never changes your systems: it reads them, and the steps it shows are for you to carry out. The software it installs, updates and removes on a host is its own.
