---
title: Send logs to it
summary: From a Linux host with one button, and from anything else over syslog.
---
You need `[logs]` turned on, as in [Install the hub](/start/install-the-hub/).

## A Linux host with a collector

1. On the Hosts page, choose **Manage** next to the host.
2. Under **Journal**, choose **Send this host's journal**.

![The Journal card with the button Send this host's journal.](/journal.png)

The lines travel over the connection the host already uses, so there is no port to open.

## Unraid, OPNsense, UniFi and other devices

These send syslog. Set the hub's address and port 5514 as the place to send to. On Unraid's template the port is 514 unless you changed it.

- **OPNsense:** System, Settings, Logging, the Remote tab. Add a destination with transport UDP(4), leave Applications, Levels and Facilities empty, tick RFC5424, then Save and Apply.
- **Unraid:** Settings, Syslog Server. Enter the hub's address under Remote syslog server and choose Apply.
- **Anything else:** look for "remote syslog" or "SIEM" in its settings.

The first time a device sends something, the hub asks. **New log sender** shows up at the top of the Logs page with its address, and nothing is stored until you choose **Keep its logs**. A sender can make up its name, so check that you know the address.

![A new log sender, with the buttons Keep its logs, Add it as a host and Ignore.](/new-sender.png)

From then on its lines are on the Logs page, most of them in words. **Show raw lines** shows them as they came.

![Lines from a firewall, an Unraid server and a web server in one list, newest first.](/lines.png)

!!! note
    Syslog isn't encrypted. Use it only on a network you trust.

## What is kept

Lines are kept for 365 days unless you change it. They stay on your hub. Routine firewall messages are left out, and the Logs page says how many.
