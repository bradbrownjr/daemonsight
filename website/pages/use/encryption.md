---
title: Replace old encryption in time
short: Replace old encryption
summary: Which of your systems use encryption with an end date, and what to do about each.
---
On December 30, 2026, NIST moved up the dates for older encryption. P-256 and Ed25519, which SSH, websites and VPNs use everywhere, are to be replaced by the end of 2027. [NIST's dates](https://csrc.nist.gov/projects/crypto-transitions/timelines) are its own approval dates, and no attack on these two is known. You have time to do this calmly.

DaemonSight shows what you use under **Encryption**. It is on the **Access** page of a Linux host, and on the **VPN** page of an OPNsense firewall.

![The Encryption card of a host: one site Chrome will refuse, keys and a tunnel to replace by the end of 2027, and what is fine.](/encryption.png)

## What to do first

1. **Fix now**: SSH still offers an algorithm that is no longer safe, such as DSA. Turn it off.
2. A site Chrome will refuse: from March 15, 2027, [Chrome stops trusting certificate authorities with a P-256 key](https://blog.google/security/keeping-https-connections-safe-in-chrome/). Get a certificate from another authority. Let's Encrypt isn't affected.
3. Everything with a date at the end of 2027: this is one Low finding for each system. It becomes Medium in the last half year.

## How to replace each part

- SSH key exchange: update OpenSSH. It has had a post-quantum one by default [since version 9.0](https://www.openssh.com/pq.html).
- SSH keys: wait until all your systems have OpenSSH 10.6 or later. Then make a new key with `ssh-keygen -t mldsa44-ed25519`, add it beside the old one, sign in with it, and remove the old one.
- Caddy sites: put `key_type p384` in the [global options](https://caddyserver.com/docs/caddyfile/options#key-type). Each site gets its new key when its certificate is next renewed. NIST accepts P-384 for longer, and there are no post-quantum certificates for websites yet.
- WireGuard: make a key with `wg genpsk` and enter it as the preshared key on both ends. [WireGuard has this](https://www.wireguard.com/protocol/) as an extra layer against quantum computers. The tunnel is down until both ends have it.
- Tailscale: [version 1.106 or later](https://tailscale.com/changelog) on every device. A connection is protected when both ends have it.

## What DaemonSight can't see

- Whether an OPNsense firewall's WireGuard peers have a preshared key. OPNsense leaves that out. Look under VPN, WireGuard, Peers.
- The SSH server of an OPNsense firewall, and anything on Unraid and UniFi.
- Web servers other than Caddy, and wildcard sites.

To turn the check off, open **Settings**, **Security checks** and clear **Enabled** under **Encryption**.
