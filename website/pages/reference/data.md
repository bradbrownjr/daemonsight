---
title: What it collects and sends
short: What it collects
summary: What a host sends to your hub, what the hub asks the internet, and what stays home.
---
Everything DaemonSight collects goes to your own hub. There is no account and no cloud service of its own, and it doesn't report anything about you or your use of it to anyone.

## What a host sends to your hub

A Linux host with a collector sends this over HTTPS, and only to the hub you set. It also sends its findings and a list of recent changes.

[[sent]]

Passwords and tokens are found by the words around them, such as `password=` or `token=`. One that stands by itself in a log line or a command can't be recognized, and is kept as it is. Give programs their secrets in a file and not on the command line.

To send less, set these in the host's `/etc/daemonsight/config.toml`. The hub can't change them:

```toml
[collector]
# no lines of container logs
log_tail_lines = 0
# nothing from inside container images
docker_read_packages = false
# never the systemd journal
journal = false
```

Unraid, OPNsense, UniFi and GitHub send nothing by themselves. The hub asks them, with the key you made. [Connect your systems](/connect/) says what it reads from each.

## Where a number comes from

![The panel behind the (i) of one open port: where it was read, the commands to check it, and the service that owns it.](/source.png)

The **(i)** next to something on a page says where it was read, when, and often the command to check it yourself.

## What the hub keeps

- **Measurements, findings and changes** are in one database in the hub's data folder.
- **Log lines** are in a folder of their own there, for a year unless you change it. They are not encrypted.
- **Keys, tokens and webhook addresses** are in files only the hub can read. No page shows them again.
- **Backups** hold the database, the config file and those secrets, but not the log lines. Store them like the server itself.

[Settings](/reference/settings/) has how long each is kept.

## What the hub asks the internet

The hub downloads public lists and compares them with your systems at home. As with any download, the other side sees your public address. The request itself says that it is DaemonSight, and which version.

[[asks]]

The **Data feeds** card on the Vulnerabilities page shows when each list was read last and whether that worked. If you turn off **CVE checks**, the hub doesn't fetch the lists about CVEs.

These are the other times something leaves your network:

- **Alerts** go to the channels you add. They have the titles of findings, which can name a host, a package or a port.
- **A web search** for a log message without an explanation opens in your browser when you choose it. Names, numbers and addresses are left out.
- **A question to an AI**, if you set one up and choose **Send**. Names and addresses are taken out, and you see the exact text first. Only further questions in a chat are sent without showing it again. With Ollama it stays on your network. [Ask an AI](/use/ask-ai/) says more.
- **Updates** come from GitHub, where the host or the container program fetches them when you ask for one.

## What it never does

- It never changes anything on a system it watches, and the steps it shows are for you to carry out. The two exceptions are DaemonSight itself: a host installs an update or removes the collector if you ask for that on the hub.
- It never connects to a host with a collector. The host connects to the hub.
- It never sends your DNS lookups or log lines anywhere by itself. A log line leaves your hub only in a question to an AI that you send, or in a web search that you open.

For how all of this is secured, read [SECURITY.md](https://github.com/bradbrownjr/daemonsight/blob/main/SECURITY.md).
