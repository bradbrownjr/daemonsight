---
title: See what keeps coming back
short: See what comes back
summary: Findings and events over time, and the ones a restart doesn't fix.
---
## Are you getting ahead of it?

![Open findings of each severity over 30 days.](/history.png)

Each bar is what was open at the end of that day. Choose one to see what opened and what cleared on that day.

## What returns after every fix

![Two findings that keep coming back, with how often and how long.](/again.png)

**Findings that keep coming back** lists what opened three times or more. Choose one to see each time it happened:

![One container that went down six times, by day and by hour of the day, with a link to the log lines around it.](/one-finding.png)

Look at **By hour of the day**. This container always goes down around noon, so something that runs at noon is the first suspect. **Lines around then** opens the log at that moment.

## Bans, restarts and new ports

![Addresses banned, restarts, new open ports and systems that did not answer, by day.](/events.png)

**Events** counts things that are no problem by themselves. A day with ten times the usual bans, or a port that opened and you don't know why, is worth a look.
