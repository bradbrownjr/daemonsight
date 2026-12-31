---
title: Anything that sends syslog
short: Anything else
summary: Routers, NAS boxes, printers and programs that can send their logs.
---
## On the hub

Logs have to be turned on, and the syslog port has to be open to your network. [Install the hub](/start/install-the-hub/) has both. The port is 5514 with the command there, and 514 with Unraid's template.

## On the device

Look for "remote syslog", "log server" or "SIEM" in its settings. Enter:

- the address of the machine the hub runs on
- the hub's syslog port
- UDP, or TCP if the device has it
- the RFC 5424 format, if there is a choice. The older format works too

On a Linux machine without a collector, rsyslog can do it. Put this in `/etc/rsyslog.d/90-daemonsight.conf`, with your hub's address, and restart rsyslog. One @ is UDP, two are TCP:

```text
*.* @@192.168.1.20:5514;RSYSLOG_SyslogProtocol23Format
```

## Keep it

The first line that arrives makes the hub ask you. Nothing is stored before you answer.

![A new log sender, with the buttons Keep its logs, Add it as a host and Ignore.](/new-sender.png)

**Keep its logs** starts storing them. **Ignore** stops the question. The name is what the device calls itself, and any device can make one up, so go by the address.

## If nothing shows up

- Check the address and the port on the device. 514 and 5514 are easy to mix up.
- Check that the container publishes the port, for both UDP and TCP.
- Check that no firewall sits between the device and the hub.
- UDP gives no error when nobody listens. If the device can use TCP, try that: it says when it can't connect.

!!! note
    Syslog isn't encrypted, and anyone on the network can send a line. Use it only on a network you trust.
