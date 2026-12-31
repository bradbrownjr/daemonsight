---
title: Install the hub
summary: One container, one folder for its data, and a password.
---
You need a machine that is always on and runs Docker. Keep the hub on your own network. Its page shows where your systems are weak, so don't open it to the internet.

## On Unraid

Run these in Unraid's terminal. They make the data folder and fetch the template:

```bash
mkdir -p /mnt/user/appdata/daemonsight
chown 10001:10001 /mnt/user/appdata/daemonsight
curl -o /boot/config/plugins/dockerMan/templates-user/my-daemonsight.xml \
  https://raw.githubusercontent.com/bradbrownjr/daemonsight/main/deploy/unraid/daemonsight.xml
```

1. Open the Docker tab and choose **Add Container**.
2. Under **Template**, choose daemonsight, and then **Apply**.

Unraid now shows it on the Docker tab like your other containers.

## Anywhere else

```bash
sudo mkdir -p /srv/daemonsight
sudo chown 10001:10001 /srv/daemonsight
sudo docker run -d --name daemonsight --restart unless-stopped \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --cap-drop ALL --security-opt no-new-privileges \
  -p 8466:8466 -p 5514:5514/udp -p 5514:5514/tcp \
  -v /srv/daemonsight:/data \
  ghcr.io/bradbrownjr/daemonsight:edge
```

The container runs as user 10001, so the folder has to belong to that number. Port 8466 is the web page. Port 5514 is for logs from devices that send syslog.

## Set a password and turn logs on

Set the password you will sign in with. Put `sudo` in front of the `docker` commands here if your account needs it; Unraid doesn't.

```bash
docker exec -it daemonsight daemonsight set-password
```

On its first start the hub wrote `config.toml` in its data folder. Add these lines at the end of it:

```toml
[logs]
enabled = true
```

Then restart the hub:

```bash
docker restart daemonsight
```

Open `http://` and the machine's address with port 8466, for example `http://192.168.1.20:8466`, and sign in. The Hosts page is empty, and **Logs** is in the menu.

## Give it an HTTPS address

A collector on another machine only sends its data over HTTPS, and it checks the certificate. So the hub needs a name with a certificate, through a reverse proxy such as Caddy:

```text
daemonsight.example.com {
	@inside remote_ip 192.168.0.0/16
	handle @inside {
		reverse_proxy 192.168.1.20:8466
	}
	respond 403
}
```

This answers only addresses on your own network. Then tell the hub the proxy's address, so it sees each visitor's own address and not the proxy's. In `config.toml`, add these two lines under `[web]` and restart the hub:

```toml
trusted_proxies = ["192.168.1.1"]
secure_cookies = true
```

From then on, sign in at the HTTPS address. If a host elsewhere has to reach the hub, see [Put it behind a reverse proxy](https://github.com/bradbrownjr/daemonsight/blob/main/docs/INSTALL.md#put-it-behind-a-reverse-proxy).

You can skip this for now if you start with Unraid, OPNsense or a device that sends syslog.
