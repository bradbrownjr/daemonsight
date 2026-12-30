"""Log lines in words."""

import json

import pytest

from daemonsight.logs.explain import APPS, explain

CTX = {"rules": {"02f4": "Default deny / state violation rule"}, "interfaces": {"re0": "WAN"}}
FW4 = "91,,,{r},re0,match,{a},in,4,0x0,,52,4100,0,DF,6,{p},60,203.0.113.9,192.0.2.1,{t}"


def caddy(**kw):
    return json.dumps({"level": "info", "ts": 1.5, "msg": "handled request", "status": 404,
                       "request": {"client_ip": "203.0.113.9", "method": "GET", "host": "a.example.com", "uri": "/x?token=abc"}, **kw})


@pytest.mark.parametrize("app,msg,want", [
    ("filterlog", FW4.format(r="02f4", a="block", p="tcp", t="40000,22,0,S,1"), "Blocked: 203.0.113.9 to 192.0.2.1 port 22 (TCP), arriving on WAN. Rule: Default deny / state violation rule"),
    ("filterlog", FW4.format(r="x", a="block", p="tcp", t="40000,22,0,FPA,1"), "Blocked, part of an older connection: 203.0.113.9 to 192.0.2.1 port 22 (TCP), arriving on WAN."),
    ("filterlog", FW4.format(r="x", a="pass", p="icmp", t="datalength=8"), "Allowed: 203.0.113.9 to 192.0.2.1 (ICMP), arriving on WAN."),
    ("filterlog", "91,,,x,re1,match,pass,out,6,0x0,0x0,64,udp,17,40,2001:db8::1,2001:db8::2,5353,53,20", "Allowed: 2001:db8::1 to 2001:db8::2 port 53 (UDP), leaving on re1."),
    ("filterlog", "91,,,x", None),
    ("unbound", "[35373:0] info: 192.168.1.20 api.example.com. A IN", "192.168.1.20 looked up api.example.com (A)"),
    ("dhcpd", "DHCPACK on 192.168.1.17 to 02:00:00:00:00:01 (tv) via re1", "tv (02:00:00:00:00:01) was given 192.168.1.17"),
    ("dhcpd", "DHCPREQUEST for 192.168.1.17 from 02:00:00:00:00:01 via re1", "02:00:00:00:00:01 asks for 192.168.1.17"),
    ("dhcpd", "DHCPDISCOVER from 02:00:00:00:00:01 (tv) via re1", "tv (02:00:00:00:00:01) is looking for an address"),
    ("lighttpd", '192.168.1.2 192.168.1.1:8443 - [30/Dec/2026:11:25:39 -0500] "GET /api/x?key=s HTTP/1.1" 200 154 "-" "DaemonSight/0.1.0"', "GET /api/x: 200, for 192.168.1.2 (DaemonSight/0.1.0)"),
    ("shop", 'INFO:     203.0.113.9:0 - "GET /api/x?token=s HTTP/1.1" 200 OK', "GET /api/x: 200 OK, for 203.0.113.9"),
    ("shop", 'INFO:     203.0.113.9:0 - "WebSocket /ws?token=s" [accepted]', "Live connection /ws: opened, for 203.0.113.9"),
    ("caddy", caddy(), "GET a.example.com/x: 404, for 203.0.113.9"),
    ("caddy", caddy(level="error", msg="dial tcp 192.0.2.2:80: connect: connection refused"), "GET a.example.com/x failed: dial tcp 192.0.2.2:80: connect: connection refused, for 203.0.113.9"),
    ("caddy", '{"msg":"received request","method":"GET","host":"localhost:2019","uri":"/config/","remote_ip":"127.0.0.1"}', "received request: GET localhost:2019/config/, for 127.0.0.1"),
    ("caddy", caddy()[:80], None), ("caddy", "[1,2]", None), ("caddy", '{"msg":5}', None),
    ("api", '{"message":"it broke","error":"timeout"}', "it broke: timeout"),
    ("sshd", "Accepted publickey for deploy from 192.168.1.23 port 51544 ssh2: ED25519 SHA256:abc", "deploy signed in from 192.168.1.23 with a key"),
    ("sshd", "Accepted password for deploy from 192.168.1.23 port 51544 ssh2", "deploy signed in from 192.168.1.23 with a password"),
    ("sshd", "Failed password for invalid user admin from 203.0.113.9 port 40112 ssh2", "Sign-in failed for unknown user admin from 203.0.113.9, wrong password"),
    ("sshd-session", "Invalid user  from 203.0.113.9 port 40112", "203.0.113.9 tried to sign in as (no name), which does not exist"),
    ("sshd", "Connection closed by invalid user oracle 203.0.113.9 port 4 [preauth]", "203.0.113.9 left without signing in, as unknown user oracle"),
    ("sshd", "Received disconnect from 203.0.113.9 port 61108:11: disconnected by user", "203.0.113.9 ended the connection: disconnected by user"),
    ("sshd", "pam_unix(sshd:session): session opened for user deploy(uid=1002) by (uid=0)", "Session started for deploy (SSH)"),
    ("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by brad(uid=1000)", "Session started for root (sudo), by brad"),
    ("sudo", "  amy : TTY=pts/0 ; PWD=/home/amy ; USER=root ; COMMAND=/usr/bin/apt install logrotate", "amy ran as root: /usr/bin/apt install logrotate"),
    ("sudo", "amy : a password is required ; PWD=/home/amy ; USER=root ; COMMAND=/usr/bin/id", "amy was refused as root (a password is required): /usr/bin/id"),
    ("CRON", "(root) CMD (curl https://user:pw@panel.example.com:2083/hook/SECRET > out)", "Scheduled job of root: curl https://panel.example.com:2083/… > out"),
    ("audit", "/index.php: Successful login for user 'amy' from: 192.168.1.23", "amy signed in to the web page from 192.168.1.23"),
    ("audit", "/index.php: Web GUI authentication error for 'amy' from 192.168.1.23", "Web page sign-in failed for amy from 192.168.1.23"),
    ("webgui", "Unsuccessful login user root from 192.168.1.23. ", "Web page sign-in failed for root from 192.168.1.23"),
    ("systemd", "Starting backup.service - Back up the shop...", "Starting: Back up the shop (backup.service)"),
    ("systemd", "backup.service: Failed with result 'exit-code'.", "backup.service failed: exit-code"),
    ("systemd", "backup.service: Main process exited, code=exited, status=1/FAILURE", "backup.service stopped by itself, exited 1/FAILURE"),
    ("systemd", "backup.service: Deactivated successfully.", "backup.service ended normally"),
    ("systemd-logind", "Removed session 168.", None), ("shop", "INFO order 7 saved", None), ("", "", None),
])
def test_explain(app, msg, want):
    assert explain(app, msg, CTX) == want


def test_a_name_that_looks_like_an_address_does_not_move_the_blame():
    assert explain("sshd", "Invalid user x from 192.0.2.7 port 1 from 203.0.113.9 port 40112").startswith("203.0.113.9 tried to sign in as x from 192.0.2.7")


@pytest.mark.parametrize("app", sorted(APPS))
@pytest.mark.parametrize("msg", ["", ",", "," * 40, "{", "{}", '{"msg":null}', '{"msg":"x","request":[]}', '{"msg":"x","request":{"uri":[1]}}', "x" * 9000, "a\nb", "(", '"' * 50, "Failed  for  from  port 1"])
def test_odd_lines_never_fail(app, msg):
    said = explain(app, msg)
    assert said is None or 0 < len(said) < 900


def test_long_hostile_lines_are_quick():
    import time
    start = time.monotonic()
    for app in APPS:
        for piece in ("a : b ; ", "from 1.2.3.4 port 1 ", "' from ", "user x ", "(x) ", "TTY=a ; PWD=b ; "):
            explain(app, (piece * 2000)[:8192])
            explain(app, "Failed password for " + (piece * 2000)[:8000])
            explain(app, "a : " + (piece * 2000)[:8000])
    assert time.monotonic() - start < 5
