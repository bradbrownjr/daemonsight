---
title: Add your first system
summary: A Linux host with a collector, or a system the hub reads by itself.
---
Start with the system you would miss most if it stopped.

## A Linux host

This works on Debian 12 and 13, Ubuntu and Fedora.

On the host, install DaemonSight. `--collector` leaves out the web page, which you have on the hub:

```bash
sudo apt install git python3-venv
git clone https://github.com/bradbrownjr/daemonsight.git
cd daemonsight
sudo ./install.sh --collector
```

On Fedora the first line is `sudo dnf install git python3`.

Then connect it to the hub:

1. On the hub's Hosts page, choose **Add a Linux host**.
2. Enter the host's own name, as the command `hostname` prints it, and choose **Add host**.

![The form for a new host, with one field for its name.](/add-host.png)

The hub shows a token once, with two commands. Run the first on the host and paste the token when it asks. Then run the second, which restarts the collector.

![The two commands to run on the host.](/commands.png)

Within a minute the host shows as Reporting on the Hosts page. If it doesn't, read what the collector says:

```bash
sudo journalctl -u daemonsight-collector -n 20
```

## Unraid, OPNsense, UniFi or GitHub

These need nothing installed.

1. In the hub's menu, choose **+** (Add a system) and the kind of system.
2. The form has a folded guide for making the key. For Unraid it is a key with the Viewer role. For OPNsense it is a user with only the privileges listed.
3. Paste the key and choose **Test connection**. It says what it could read, and what the key is missing.
4. If the system has a certificate it signed itself, compare the fingerprint shown with the one on the system before you accept it.
5. Save.

The first reading takes a few seconds. Each kind has its own page with all the steps: [Unraid](/connect/unraid/), [OPNsense](/connect/opnsense/), [UniFi](/connect/unifi/) and [GitHub](/connect/github/).

![The form to add a system: its kind, name, address and key, and the Test connection button.](/add-system.png)
