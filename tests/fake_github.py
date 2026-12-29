"""A stand-in for api.github.com's Dependabot alerts list, as an httpx transport. It enforces what the real one was seen to do on
2026-12-29 (status codes and messages) and what the docs say (pages by cursor, the headers a client must send), and it fails the test
on any request the hub must never make."""

from __future__ import annotations

import json
from urllib.parse import parse_qs

import httpx

TOKEN = "github_pat_11AAAAAAA0abcdefghijklmnop_qrstuvwxyz0123456789"


def alert(number: int, package: str = "vite", *, cve: str | None = "CVE-2026-140097", ghsa: str = "GHSA-p4f5-76q4-ffq7", severity: str = "critical",
          ecosystem: str = "npm", manifest: str = "package-lock.json", scope: str | None = "runtime", relationship: str = "direct",
          fixed: str | None = "8.3.7", summary: str = "A flaw", classification: str = "general", state: str = "open",
          vrange: str = ">= 8.3.0, < 8.3.7", **extra) -> dict:
    pkg = {"ecosystem": ecosystem, "name": package}
    return {"number": number, "state": state, "html_url": f"https://github.com/x/y/security/dependabot/{number}", "created_at": "2026-12-16T18:00:00Z",
            "dependency": {"package": pkg, "manifest_path": manifest, "scope": scope, "relationship": relationship},
            "security_advisory": {"ghsa_id": ghsa, "cve_id": cve, "severity": severity, "summary": summary, "description": "long text",
                                  "classification": classification, "epss": None},
            "security_vulnerability": {"package": pkg, "severity": severity, "vulnerable_version_range": vrange,
                                       "first_patched_version": {"identifier": fixed} if fixed else None}, **extra}


class FakeGitHub(httpx.AsyncBaseTransport):
    """`repos`: name -> list of alerts, or one of "disabled", "missing", "forbidden", "moved", "error", "limited", "down"."""

    def __init__(self, repos: dict, token: str = TOKEN, page: int = 100):
        self.repos, self.token, self.page = repos, token, page
        self.requests: list[httpx.Request] = []
        self.limit_headers = {"retry-after": "120"}
        self.expires: str | None = None         # the token's expiry header
        self.owned: list | int | None = None    # what /user/repos answers: rows, an HTTP status, or None for just `repos`

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        got = self._answer(request)
        if self.expires and got.status_code != 401:
            got.headers["github-authentication-token-expiration"] = self.expires
        return got

    @property
    def reads(self) -> list[httpx.Request]:
        """The requests for alerts, without the one for the list of repositories."""
        return [r for r in self.requests if r.url.path != "/user/repos"]

    def _repos(self, q: dict) -> httpx.Response:
        assert set(q) == {"affiliation", "per_page", "page"} and q["affiliation"] == ["owner"], q
        if isinstance(self.owned, int):
            return self._say(self.owned, "Resource not accessible by personal access token")
        rows = [{"full_name": n, "archived": False, "fork": False} for n in self.repos] if self.owned is None else self.owned
        size, page = int(q["per_page"][0]), int(q["page"][0])
        return httpx.Response(200, content=json.dumps(rows[size * (page - 1):size * page]).encode())

    def _answer(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = request.url
        assert request.method == "GET" and url.scheme == "https" and url.host == "api.github.com", str(url)
        assert not request.content and self.token not in str(url)
        assert request.headers["accept"] == "application/vnd.github+json" and request.headers["x-github-api-version"] == "2026-03-10"
        assert request.headers["user-agent"].startswith("DaemonSight/")
        parts = url.path.strip("/").split("/")
        if url.path == "/user/repos":
            if request.headers.get("authorization") != f"Bearer {self.token}":
                return self._say(401, "Bad credentials")
            return self._repos(parse_qs(url.query.decode()))
        assert parts[0] == "repos" and parts[3:] == ["dependabot", "alerts"], url.path
        q = parse_qs(url.query.decode())
        assert set(q) <= {"state", "per_page", "after"} and q["state"] == ["open"], q
        if request.headers.get("authorization") != f"Bearer {self.token}":
            return self._say(401, "Bad credentials")
        got = self.repos.get("/".join(parts[1:3]), "missing")
        if got == "down":
            raise httpx.ConnectError(f"connection refused {self.token}", request=request)
        if got == "disabled":
            return self._say(403, "Dependabot alerts are disabled for this repository.")
        if got == "forbidden":
            return self._say(403, "Resource not accessible by personal access token")
        if got == "missing":
            return self._say(404, "Not Found")
        if got == "moved":
            return httpx.Response(301, headers={"location": "https://evil.example/repositories/1"}, json={"message": "Moved Permanently"})
        if got == "limited":
            return httpx.Response(403, headers=self.limit_headers, json={"message": "You have exceeded a secondary rate limit"})
        if got == "error":
            return self._say(502, "Bad gateway")
        size = min(int(q["per_page"][0]), self.page)
        start = int(q["after"][0].removeprefix("Y3Vyc29y_").rstrip("=")) if "after" in q else 0
        headers = {}
        if start + size < len(got):
            headers["link"] = (f'<https://api.github.com/repositories/1/dependabot/alerts?state=open&per_page={size}&after=Y3Vyc29y_{start + size}%3D>; '
                               'rel="next"')
        return httpx.Response(200, headers=headers, content=json.dumps(got[start:start + size]).encode())

    @staticmethod
    def _say(status: int, message: str) -> httpx.Response:
        return httpx.Response(status, json={"message": message, "documentation_url": "https://docs.github.com/rest"})
