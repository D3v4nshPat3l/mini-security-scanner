"""Tests that never touch a real website."""

import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

import main
import scanner


def fake_site(routes: dict[str, httpx.Response]) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        return routes.get(request.url.path, httpx.Response(404, text="not found"))
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_normalise_domain():
    assert scanner.normalise_domain("HTTPS://Example.com/login") == "example.com"
    with pytest.raises(ValueError):
        scanner.normalise_domain("localhost")
    with pytest.raises(ValueError):
        scanner.normalise_domain("exa mple.com")


def test_missing_headers_are_reported_with_evidence():
    response = httpx.Response(200, request=httpx.Request("GET", "https://example.com/"))
    findings = {f.check: f for f in scanner.check_headers(response)}
    hsts = findings["header:strict-transport-security"]
    assert hsts.status == "fail"
    assert "No strict-transport-security header" in hsts.evidence
    assert findings["clickjacking"].status == "fail"


def test_good_headers_pass():
    response = httpx.Response(200, request=httpx.Request("GET", "https://example.com/"), headers={
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    })
    assert all(f.status == "pass" for f in scanner.check_headers(response))


def test_cookie_flags():
    response = httpx.Response(200, headers=[
        ("Set-Cookie", "session=abc; Path=/"),
        ("Set-Cookie", "prefs=x; Secure; HttpOnly; SameSite=Lax"),
    ])
    findings = {f.check: f for f in scanner.check_cookies(response)}
    assert findings["cookie:session"].status == "fail"
    assert "secure" in findings["cookie:session"].title
    assert findings["cookie:prefs"].status == "pass"


def test_exposed_git_is_caught_but_soft_404_is_not():
    client = fake_site({
        "/.git/HEAD": httpx.Response(200, text="ref: refs/heads/main\n"),
        # Many sites answer every path with a 200 HTML page. That is not a leak.
        "/.env": httpx.Response(200, text="<html><body>Page not found</body></html>"),
    })
    findings = {f.check: f for f in asyncio.run(
        scanner.check_exposed_files(client, "https://example.com"))}
    assert findings["exposed:/.git/HEAD"].status == "fail"
    assert findings["exposed:/.env"].status == "pass"


def test_failed_check_is_reported_not_hidden():
    async def broken():
        raise httpx.ConnectTimeout("timed out")
    findings = asyncio.run(scanner.run_check("http", broken()))
    assert findings[0].status == "error"
    assert "ConnectTimeout" in findings[0].evidence


def test_score():
    f = scanner.Finding
    findings = [f("a", "fail", "high", "", ""), f("b", "fail", "low", "", ""),
                f("c", "pass", "info", "", ""), f("d", "error", "info", "", "")]
    assert scanner.score(findings) == 71


def test_scan_refuses_unverified_domain(monkeypatch):
    async def no_records(name):
        return []
    monkeypatch.setattr(scanner, "txt_records", no_records)
    main.last_scan.clear()
    response = TestClient(main.app).post("/scan", json={"domain": "example.com"})
    assert response.status_code == 403


def test_scan_runs_for_verified_domain(monkeypatch):
    async def verified(name):
        return [main.token_for("example.com")]

    async def fake_scan(domain):
        return {"domain": domain, "score": 100, "findings": []}

    monkeypatch.setattr(scanner, "txt_records", verified)
    monkeypatch.setattr(scanner, "scan", fake_scan)
    main.last_scan.clear()
    client = TestClient(main.app)
    assert client.post("/scan", json={"domain": "example.com"}).status_code == 200
    # Second request inside the cooldown is refused.
    assert client.post("/scan", json={"domain": "example.com"}).status_code == 429
