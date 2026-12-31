---
title: Fix your first problem
summary: Find what keeps going wrong, read what it means, fix it, and mark it resolved.
---
## Find it

Open **Logs**. The table **Repeated problems** has every error and warning that came more than once, the most frequent first. Lines that say the same thing count as one problem, so ten thousand lines about one broken site are one row.

![The list of repeated problems. The first one is open and shows what it means and what to do.](/problems.png)

Each row has when it happened, how many lines there were and when the last one came. **New** means it wasn't seen before the time shown.

## Read what it means

Open **What it means** under a problem. It says what happened, what to do about it, and where that comes from. For example, a site that answers 502 with "connection refused" means the proxy works and the program behind it doesn't run, or uses another port.

Not every message has an explanation yet. For those there is a web search with the message in it. Names of your systems, devices and accounts, and all addresses, are left out of the search.

The same explanations are on this site under [Fix common problems](/fix/).

## Look closer

Choose the problem itself. The page now shows only that problem: when it happened, which addresses were in it, and its lines.

![The chart of one problem. It began at 3 AM and has not stopped.](/one-problem.png)

Here the site stopped answering at 3 AM, so the question is what changed at 3 AM. Drag across the chart to see one part of the day. **Show raw lines** shows them as the program wrote them.

## Mark it resolved

When you have fixed it, choose **Mark resolved**. The problem leaves the list. If it happens again, one new line is enough to bring it back to the top, marked **Back**.

Nothing is deleted. The lines stay in the log, and **Show resolved** lists what you marked.

## Then look at the findings

Logs show what went wrong. The Hosts page shows what could: a port the internet can reach, a package with a known hole, a disk that is nearly full. The worst come first, each with its steps. If one is as you want it, choose **Accept** and write down why. It comes back if what you accepted changes.

![Findings of one host, the worst first, each with What to do, Details and Accept.](/findings.png)

## Next

- [Get alerts](/use/alerts/), so you don't have to look every day
- [Read your logs](/use/logs/) and [work through findings](/use/findings/)
