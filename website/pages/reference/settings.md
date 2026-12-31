---
title: Settings
summary: Every setting, its default, and where to change it.
---
There are two places. Most of what you want to change is on the hub's **Settings** page. The rest is in a file, because a mistake there could lock you out of the page you'd need to fix it.

## On the Settings page

Open the menu at the top right of the hub and choose **Settings**. A change applies without a restart.

![Settings for how long history is kept, each with its value, where that comes from and what it does.](/settings.png)

What you set here wins over the config file. **Reset to default** goes back.

[[settings]]

Notification channels have their own rules: [Get alerts](/use/alerts/).

## In the hub's config file

The file is `config.toml` in the hub's data folder. Restart the hub after a change. An option belongs under the section in front of its dot, so `logs.keep_days` is written like this:

```toml
[logs]
keep_days = 90
```

[[options-hub]]

## In a host's config file

On a Linux host with a collector the file is `/etc/daemonsight/config.toml`. Restart the collector after a change:

```bash
sudo systemctl restart daemonsight-collector
```

Options without a dot go at the top of the file, before the first section.

[[options-host]]

## In either file

A hub has a web page, and so does a host, on its own address `127.0.0.1` unless you change that.

[[options-both]]

The settings under Retention and Backups work in a host's file too.
