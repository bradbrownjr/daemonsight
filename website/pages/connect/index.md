---
title: Connect your systems
short: Overview
summary: What each kind of system needs, and what you get for it.
---
| System | What it needs | What you see |
|---|---|---|
| [Linux](/connect/linux/) | A collector on the host | Services, open ports, updates and holes, containers, bans, who can sign in, usage, logs |
| [Unraid](/connect/unraid/) | A key with the Viewer role | Array and disks, containers, VMs, notifications, usage, logs |
| [OPNsense](/connect/opnsense/) | A user with a few privileges | Rules, port forwards, sites, VPNs, updates, usage, logs |
| [UniFi](/connect/unifi/) | A key from a View Only admin | Devices, firmware, Wi-Fi security, names for the devices in your logs |
| [GitHub](/connect/github/) | A token that reads alerts | Packages with known holes in your repositories |
| [Anything else](/connect/syslog/) | It can send syslog | Its logs |

## It only reads

DaemonSight only ever asks for data. Unraid and GitHub have keys that can't change anything. On OPNsense and UniFi a key can do more than read, and their pages say how to limit it.

The hub keeps each key in a file only it can read, and never shows it again.

## Add one

In the hub's menu, choose **+** (Add a system) and the kind. The form has the steps for making the key, and **Test connection** says what the key can read before you save.

![The form to add a system: its kind, name, address and key.](/add-system.png)

If the hub is a container on Unraid and the test gets no answer, look at the container's network first. A container with its own address on your network can't reach the Unraid server it runs on, unless you turn on "Host access to custom networks" in Unraid's Docker settings.
