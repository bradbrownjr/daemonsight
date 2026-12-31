---
title: Get alerts
summary: A message to your phone, chat or mailbox when something needs you.
---
DaemonSight can send to Ntfy, Slack, Discord and email. Add as many channels as you like, each with its own rules.

## Add a channel

1. Open the menu at the top right, **Settings**, then the **Notifications** tab.
2. Choose **Add a channel**, pick the type and fill in the fields.
3. Choose **Save channel**, open it again with **Manage**, and press **Send test**. It says what the service answered.

![The form for a new channel: type, name, server, topic, severities and when to send.](/channel.png)

## Choose what you get

- **Severities to send:** Critical and High unless you change it.
- **Send:** immediately, in a digest, or both. A message goes out when a finding opens or gets worse. What is found in one go arrives in one message.
- **Remind before and after a deadline:** one more message a day before a finding's date passes, or 12 hours before when there were only three days.
- **Digest:** daily, weekly or monthly, at a time you choose. If nothing changed and nothing is overdue, none is sent, unless you turn off **Skip empty digests**.

A finding you accepted never sends anything. A new channel doesn't repeat what was already open.

![The list of channels, with what each receives and when the next digest is.](/channels.png)

## What each service needs

- **Ntfy:** a server and a topic. On the public server anyone who knows the topic can read it, so use a long one nobody would guess, or a server with logins. Subscribe to the same topic in the Ntfy app.
- **Slack:** the URL of an [incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) for one channel.
- **Discord:** a webhook URL, from the channel's settings under Integrations.
- **Email:** your mail server, its port and a login. Gmail needs an [app password](https://support.google.com/mail/answer/185833), not your normal one.

A webhook URL works like a password: whoever has it can post. DaemonSight keeps it in a file only the hub can read, and never shows it again.

If a message can't be sent, the hub tries again for a day. The list of channels then shows what went wrong.
