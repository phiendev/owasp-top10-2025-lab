"""Minimal stdlib HTTP client shared by the attack and benign scripts."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field


def md5_hex(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    set_cookies: list[str]
    body: str

    def json(self):
        try:
            return json.loads(self.body)
        except json.JSONDecodeError:
            return {}


@dataclass
class Client:
    base_url: str = field(
        default_factory=lambda: os.environ.get("LAB_APP_URL", "http://app:8000").rstrip("/")
    )
    cookies: dict[str, str] = field(default_factory=dict)

    def request(
        self,
        method: str,
        path: str,
        json_body: dict | None = None,
        headers: dict | None = None,
    ) -> Response:
        url = path if path.startswith(("http://", "https://")) else self.base_url + path
        data = None
        req_headers = {"User-Agent": "owasp-lab-attacker/1.0"}
        req_headers.update(headers or {})
        if json_body is not None:
            data = json.dumps(json_body).encode()
            req_headers["Content-Type"] = "application/json"
        if self.cookies:
            req_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        request = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=10) as resp:
                raw_headers, status = resp.headers, resp.status
                body = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            raw_headers, status = exc.headers, exc.code
            body = exc.read().decode("utf-8", "replace")
        set_cookies = raw_headers.get_all("Set-Cookie") or []
        self._store_cookies(set_cookies)
        return Response(
            status=status,
            headers={k.lower(): v for k, v in raw_headers.items()},
            set_cookies=set_cookies,
            body=body,
        )

    def _store_cookies(self, set_cookies: list[str]) -> None:
        for header in set_cookies:
            name, _, value = header.split(";", 1)[0].partition("=")
            self.cookies[name.strip()] = value.strip()

    def get(self, path: str, **kwargs) -> Response:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, json_body: dict | None = None, **kwargs) -> Response:
        return self.request("POST", path, json_body=json_body, **kwargs)
