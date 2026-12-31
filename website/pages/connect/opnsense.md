---
title: OPNsense
summary: A user of its own with a few privileges, and the firewall's logs.
---
OPNsense has no privilege that only reads: each one covers a whole page. DaemonSight only asks for data, but the key could do more, so give it a user that has these privileges and nothing else.

## Make a user and a key

1. In OPNsense, open System, Access, Users and add a user, for example `daemonsight`. Leave it out of every group, and give it a password nobody will use.
2. Under Effective Privileges, add only these:

[[privileges]]

3. Save, edit the user again and create an API key with the + under API keys. A text file downloads once, with a key and a secret.

If you leave a privilege out, only the page that needs it stays empty. System: Firmware is the broadest one. Without it you lose the finding about waiting updates, and the key can't install anything or reboot.

## Add it to the hub

1. In the hub's menu, choose **+** (Add a system), then OPNsense.
2. Enter a name and the web page's address with its port, for example `https://fw.example.lan:8443`.
3. Paste the key and the secret, and choose **Test connection**. It lists what it can read, and the name of any privilege that is missing.
4. A firewall's certificate is usually one it made itself. Compare the fingerprint, then confirm it.
5. Choose **Save**.

![The form to add an OPNsense firewall.](/add-opnsense.png)

## What you see

![Rules that let traffic in from the internet. One has no description and lets everything in.](/firewall-rules.png)

Rules and forwards that let the internet in, sites in Caddy, VPN connections, gateways and services. You get a finding for a forward that leads nowhere, a rule that lets everything in, a gateway that is down, and an update with the holes it closes.

## Send its logs

This is what makes the Logs page useful: every blocked connection, every DNS lookup, and the names of the devices.

1. In OPNsense, open System, Settings, Logging and choose the Remote tab.
2. Add a destination with transport UDP(4), the address of the machine the hub runs on, and its syslog port.
3. Leave Applications, Levels and Facilities empty, which sends everything.
4. Tick RFC5424, then Save and Apply.
5. On the hub's Logs page, choose **Keep its logs** when the firewall shows up.

DNS lookups are only there if the firewall's DNS server logs them. In OPNsense that is a setting of Unbound DNS.

## If it runs CrowdSec

The hub can tell you when CrowdSec bans an address you depend on, such as your backup server's. Edit the firewall on the hub and tick **Read CrowdSec bans**. [The install guide](https://github.com/bradbrownjr/daemonsight/blob/main/docs/INSTALL.md#read-crowdsec-bans-from-an-opnsense-firewall) says how to make the key.
