---
title: See what was busy
summary: CPU, memory, disk and network for up to a year, and the programs behind each peak.
---
## Compare your systems

![CPU, memory, disk and network of five systems side by side over two days.](/usage-all.png)

The Usage page puts every system side by side for 48 hours, 7 days, 30 days or 1 year. Choose a system to open its own charts.

## Look at one system

![CPU, memory and network of one server, with three peaks in the CPU chart.](/usage.png)

The line is the average, and the shaded part reaches up to the highest reading. An orange dot is something DaemonSight recorded about this system then, such as a new finding or an update. Drag across a chart to zoom in, and everything on the page follows.

## Find out who it was

![The busiest times: a nightly backup and an import of orders, with how much each used.](/busy.png)

**Busiest times** lists when the CPU was at 85% or more, and what used the most then: services and programs on a Linux host, containers on Unraid. In this example two of the three peaks are the nightly backup, and the third is an import somebody started in the afternoon. **Log lines** shows what was logged at that moment.

![The services and containers that use the most CPU and memory now.](/programs.png)

**Using the most now** has the same for this moment. Drag across a chart, and it shows that time instead. This page has only the names of programs, not what was typed after them. [What it collects](/reference/data/)

A full disk shows up here long before it is full. Look at the 30 days view: a line that climbs a little every day tells you how much time is left.
