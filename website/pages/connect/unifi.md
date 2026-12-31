---
title: UniFi
summary: Your access points and switches, read with a View Only admin's key.
---
UniFi has no key that only reads. A key can do what the admin who made it can do, so make it as an admin that can only view.

## Make a key

1. In the UniFi Network app, open Admins in the left bar and choose the + at the top right.
2. Add a local admin, for example `daemonsight`, with the View Only role. Finish the invitation, so it can sign in.
3. Sign in as that admin, open Integrations and create an API key. It is shown once.

Ubiquiti's own pages: [Adding admins](https://help.ui.com/hc/en-us/articles/28692158912279) and [Getting started with the API](https://help.ui.com/hc/en-us/articles/30076656117655).

## Add it to the hub

1. In the hub's menu, choose **+** (Add a system), then UniFi Network.
2. Enter a name and the console's https address, with its port if it isn't 443.
3. Paste the key and choose **Test connection**. It shows the version, and how many devices it found.
4. The console usually has a certificate it made itself. Compare the fingerprint, then confirm it.
5. Choose **Save**.

![The form to add a UniFi Network controller.](/add-unifi.png)

## What you see

Every device with its model and firmware, and your Wi-Fi networks with their kind of security. Wi-Fi passwords are never read. You get a finding for:

- a device that has been offline for two hours
- firmware that is waiting
- an open Wi-Fi network, or one with old encryption
- a version of UniFi OS, UniFi Network or a device's firmware with a known hole, and the version that closes it

The names UniFi knows also show up in your logs, so you see the name of the TV and not only its address.

## Send its logs

In the UniFi console, turn on sending logs to a remote syslog (SIEM) server, with the address of the machine the hub runs on and its syslog port. Access points and switches may send from their own addresses. Each shows up on the Logs page, where you choose **Keep its logs**.
