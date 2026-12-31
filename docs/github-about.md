# GitHub repository settings (manual)

Not applied by any script. Set in the repository's web UI or with `gh`. Applied on 2026-12-31, except the social preview, which only the web UI can set.

## About description

Settings via the gear next to "About" on the repository page (350 characters at most; keep it near 140, since the mobile app and search results cut longer text).

```
Logs you can understand, and guidance on how to fix what they show. Self-hosted, for Linux servers, Docker, Unraid, OPNsense and UniFi.
```

## Website

```
https://daemonsight.us
```

## Topics

At most 20, lowercase letters, numbers and hyphens (GitHub Docs: classifying your repository with topics).

```
self-hosted homelab logs syslog log-management security attack-surface cve docker unraid opnsense unifi crowdsec fail2ban caddy linux server-monitoring dashboard python fastapi
```

## Social preview

Upload `docs/images/social-preview.png` (1280 x 640 px, PNG, under 1 MB) at Settings, then Social preview, Edit, Upload an image. GitHub asks for at least 640 x 320 px, 1280 x 640 px for the best display.
Remake it with `python scripts/social_preview.py`.
