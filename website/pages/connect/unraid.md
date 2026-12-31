---
title: Unraid
summary: Read over its own API with a key that can't change anything.
---
## Make a key

1. In Unraid, open Settings, Management Access, API Keys.
2. Create a key named `daemonsight` with only the Viewer role, and no extra permissions. DaemonSight refuses a key that can do more.
3. Copy it. Unraid shows it once.

[Unraid's own page about API keys](https://docs.unraid.net/API/programmatic-api-key-management/) has pictures of this.

## Add it to the hub

1. In the hub's menu, choose **+** (Add a system), then Unraid.
2. Give it a name, and the https address you use for its web page. If Use SSL/TLS is set to Strict in Unraid, that is the myunraid.net address.
3. Paste the key and choose **Test connection**.
4. If Unraid uses a certificate it made itself, the test shows its fingerprint. Compare it with the one in Unraid, then confirm it.
5. Choose **Save**.

![The form to add an Unraid server.](/add-system.png)

## What you see

![The array: how full it is, and past parity checks with their errors.](/unraid-disks.png)

![Containers grouped by folder, with their state, CPU, memory, updates and published ports.](/unraid-containers.png)

Disks, containers, VMs and notifications each have a page. You get a finding for a full or hot disk, disk errors, an old parity check, a container that disappeared after a failed update, and more.

## Send its logs

1. In Unraid, open Settings, Syslog Server.
2. Under Remote syslog server, enter the address of the machine the hub runs on. If there is a port field, use the hub's syslog port.
3. Choose Apply.
4. On the hub's Logs page, choose **Keep its logs** when the new sender shows up.

If the hub runs on the same server, the lines come from an address of Docker's own network, such as 172.18.0.1. That is the one to keep.

## See inside your container images

Unraid's API doesn't list Docker's images and volumes. A second small container, the Docker reader, can. It then shows which images have known holes and which ones nothing uses any more.

It needs Docker's socket, which is as good as root on the server, so read about it before you decide: [Add the Docker reader](https://github.com/bradbrownjr/daemonsight/blob/main/docs/INSTALL.md#add-the-docker-reader-to-an-unraid-server). Everything else works without it.
