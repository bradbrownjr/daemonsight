---
title: Work through findings
summary: What to fix first, how to fix it, and what to do with the ones you meant.
---
A finding is something DaemonSight noticed by comparing what your systems report: a port the internet can reach, an update with a deadline, a disk that is nearly full. The Hosts page counts them for each system. Choose a system to see its list.

## Take the top one

![Findings of one server, the worst first.](/findings.png)

The worst come first. A finding about a known hole has a date to fix it by. The date follows [CISA's rules for US government systems](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk), which look at whether the internet can reach the program, whether the hole is already being used in attacks, and how much an attacker could do with it.

## Do the steps

![An open finding with three steps under What to do.](/steps.png)

**What to do** has the steps. If one command fixes it, the command is there with a **Copy** button. **Details** has the reasons and the numbers behind it.

DaemonSight never runs any of this for you. When you've fixed it, the finding goes away by itself the next time the system is read.

To do several at once, open the **Report** of a system. It puts the open findings in a sensible order, updates first, with the commands merged. You can copy it, download it or print it.

## Accept what you meant

Some findings are the way you want it. Your VPN's port is open to the internet because that's its job.

![The box that asks why the finding is accepted.](/accept.png)

Choose **Accept** and write down why. The finding stays in the list with your note, but it no longer counts and sends no alerts. If what you accepted changes, such as another program on that port, it comes back marked **Changed**.

## Tell it which ports are public

A port the internet can reach is a finding until you say you expect it. On a Linux host, list the ones you mean to serve in `/etc/daemonsight/config.toml`:

```toml
[exposure]
expected_public = ["22/tcp", "80/tcp", "443/tcp", "443/udp", "51820/udp"]
```

Then restart the collector with `sudo systemctl restart daemonsight-collector`. The Exposure page marks those ports **Expected**:

![Ports of one server. Three are expected, and one is not.](/exposure.png)
