---
title: GitHub
summary: Packages with known holes in your own repositories, ranked like the rest.
---
GitHub's Dependabot already knows which packages in your repositories have holes. DaemonSight reads those alerts once an hour and puts them in the same list as your servers, with the same dates to fix them by.

## Turn on the alerts

In each repository, open Settings, Advanced Security, and enable Dependabot alerts. [GitHub's page about it](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/configure-dependabot-alerts)

## Make a token

1. On GitHub, open your profile picture, Settings, Developer settings, Personal access tokens, Fine-grained tokens, and choose Generate new token.
2. Name it `daemonsight`, choose when it expires, and the account that owns the repositories.
3. Under Repository access, choose All repositories. DaemonSight can then tell you about a new one you haven't added.
4. Under Repository permissions, set Dependabot alerts to Read-only. Add nothing else.
5. Generate it and copy it. GitHub shows it once.

## Add it to the hub

1. In the hub's menu, choose **+** (Add a system), then GitHub.
2. List the repositories, one on each line, as `owner/name`.
3. Paste the token, choose **Test connection**, and see that every repository could be read. Then **Save**.

![The form to add GitHub repositories.](/add-github.png)

## What you see

![Packages with open alerts, with the repository, how soon to fix it and the version that does.](/repositories.png)

One finding for each package, the ones already used in attacks first. For a repository that never runs anywhere the internet can reach, set **Reachable from the internet** to No on the Alerts page. Its alerts then rank lower.

You get a finding 14 days before the token expires.

!!! note
    GitHub closes an alert when the repository is fixed. What runs on your server is only fixed after you deploy.
