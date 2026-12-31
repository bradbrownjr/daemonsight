---
title: Linux
summary: A small collector on Debian, Ubuntu or Fedora.
---
[Add your first system](/start/add-a-system/) has the steps to install the collector and connect it. This page is about what comes after.

## What it reads

- CPU, memory, disks and network, and which services and programs use them
- systemd services, and which ones failed
- Open ports, checked against the firewall's rules, port forwards and Docker's published ports
- Waiting updates, and packages with known holes
- Containers, and the packages inside their images
- Caddy, fail2ban and CrowdSec, if they are there
- SSH settings, keys and accounts that can become root
- The systemd journal, if you turn it on

The host sends this to the hub over HTTPS. Nothing connects to the host. If the hub is down, the collector keeps what it has and sends it later.

## Send its logs

Choose **Manage** next to the host on the Hosts page, and under **Journal** choose **Send this host's journal**.

![The Journal card with the button Send this host's journal.](/journal.png)

One noisy program can hide the rest. To leave out its routine lines, add a rule to the hub's `config.toml` and restart the hub. Warnings and errors are kept anyway:

```toml
[logs]
enabled = true
skip = [
  {host = "web-01", unit = "shop.service", contains = "sqlalchemy.engine"},
]
```

## Settings on the host

They are in `/etc/daemonsight/config.toml`. Restart the collector after a change.

A laptop or desktop is often off. Say so, and it shows as Offline and not as a problem. This line goes at the top of the file, before anything in square brackets:

```toml
role = "workstation"
```

DaemonSight works out which fail2ban jail protects which service. If it says a service has no jail and you know it has one, link them:

```toml
[exposure.jail_covers]
nginx-http-auth = ["nginx.service"]
```

[Work through findings](/use/findings/) shows how to list the ports you expect to be public.

## Update it

Update the hub first. Hosts on another version then have an **Update** button on the Hosts page. The host picks it up with its next upload, installs it, and says so under Recent changes.

If you don't want the hub to do this, turn it off on the host:

```toml
[upload]
remote_update = false
```

## Remove it

Choose **Manage**, then **Remove from hub**. **Uninstall the collector first** is ticked for a host that is reporting, so the host cleans up after itself before its history is deleted.
