---
title: Read your logs
summary: From a whole day down to the one line that explains it.
---
The Logs page has everything your systems send, in one place. The charts and the search narrow it down, and the list of lines under them follows along.

## Start with the orange bars

![A day of logs as two charts: all lines in blue, errors and warnings in orange.](/activity.png)

The blue chart counts every line. The orange one counts only errors and warnings, so a problem stands out even on a busy day. Choose a bar, or drag across several, and everything below shows only that time. **Zoom in** then draws the same time in finer steps.

Under the charts, **Repeated problems** explains what went wrong most often. [Fix your first problem](/start/first-problem/) goes through that list.

## Look for something

- **Text** finds lines with exactly what you type, in upper or lower case. The start of the last word is enough: `weath` finds `weather`. The middle of a word isn't found.
- **System** shows one system.
- **Kind** shows firewall traffic, DNS lookups, sign-ins, web server lines or kernel messages.
- **Level** shows errors, or errors and warnings.
- **Period** goes from the last hour to everything that is kept.

For example, Kind set to Sign-ins shows who got in and who didn't:

![Two sign-in lines: one accepted with a key, one failed with a wrong password.](/sign-ins.png)

## Read a line

Lines DaemonSight understands are put into words. **Raw** next to a line shows how it came in, and **Show raw lines** does it for all of them.

Choose a line's time to see what every system logged in the five minutes before and after it. That is often where the cause is: a site stops answering, and a minute earlier its container ran out of memory.

The list refreshes by itself. It waits while you scroll or select text, and **Pause** stops it.

## See who is behind it

![The busiest ports that were blocked, the most frequent DNS lookups, and the programs that wrote the most lines.](/busiest.png)

**Busiest** ranks what fills your logs. Choose a port, a lookup or a program to see only that.

If your firewall sends its logs, two more cards look for trouble inside your own network:

- **Suspicious devices** lists a device at home that tried to reach an address on CrowdSec's list, or that keeps failing to sign in somewhere.
- **Known-bad lookups** compares the names your devices look up with public lists of malware domains and mining pools. The comparison runs on your hub, and no lookup is sent anywhere.

![A device that tried five times to reach a blocked address.](/suspicious.png)
