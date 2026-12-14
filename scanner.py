"""A small website security scanner.

Every finding carries the evidence that produced it, and a check that
could not run says so instead of quietly passing.
"""

import asyncio
import re
import socket
import ssl
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")


@dataclass
class Finding:
    check: str
    status: str  # "pass", "fail" or "error"
    severity: str  # "info", "low", "medium" or "high"
    title: str
    evidence: str
    fix: str = ""


def normalise_domain(raw: str) -> str:
    domain = raw.strip().lower().removeprefix("https://").removeprefix("http://")
    domain = domain.split("/")[0].rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise ValueError(f"not a valid domain name: {raw!r}")
    return domain


# ---------------------------------------------------------------- DNS

async def txt_records(name: str) -> list[str]:
    try:
        answer = await dns.asyncresolver.resolve(name, "TXT", lifetime=5)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    return [b"".join(r.strings).decode(errors="replace") for r in answer]


async def check_spf(domain: str) -> Finding:
    spf = [t for t in await txt_records(domain) if t.lower().startswith("v=spf1")]
    if not spf:
        return Finding("spf", "fail", "medium", "No SPF record",
                       f"No TXT record starting with v=spf1 on {domain}",
                       "Publish an SPF record listing the servers allowed to send your mail.")
    if len(spf) > 1:
        return Finding("spf", "fail", "medium", "More than one SPF record",
                       " | ".join(spf), "Merge them into a single v=spf1 record.")
    if spf[0].rstrip().endswith("+all"):
        return Finding("spf", "fail", "high", "SPF allows anyone to send", spf[0],
                       "End the record with -all or ~all, never +all.")
    return Finding("spf", "pass", "info", "SPF record present", spf[0])


async def check_dmarc(domain: str) -> Finding:
    records = [t for t in await txt_records(f"_dmarc.{domain}")
               if t.lower().startswith("v=dmarc1")]
    if not records:
        return Finding("dmarc", "fail", "medium", "No DMARC record",
                       f"No v=DMARC1 TXT record at _dmarc.{domain}",
                       "Start with p=none and a rua= address, then move to quarantine or reject.")
    policy = re.search(r"\bp=(\w+)", records[0])
    if policy and policy.group(1).lower() == "none":
        return Finding("dmarc", "fail", "low", "DMARC policy is p=none", records[0],
                       "p=none only monitors. Move to p=quarantine once reports look clean.")
    return Finding("dmarc", "pass", "info", "DMARC policy enforced", records[0])


async def check_caa(domain: str) -> Finding:
    try:
        answer = await dns.asyncresolver.resolve(domain, "CAA", lifetime=5)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return Finding("caa", "fail", "low", "No CAA record",
                       f"No CAA record on {domain}",
                       "Add CAA records naming the certificate authorities you actually use.")
    return Finding("caa", "pass", "info", "CAA record present",
                   "; ".join(r.to_text() for r in answer))


# ---------------------------------------------------------------- TLS

def fetch_certificate(domain: str) -> tuple[dict, str]:
    context = ssl.create_default_context()  # verifies the chain and the hostname
    with socket.create_connection((domain, 443), timeout=5) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as tls:
            return tls.getpeercert(), tls.version()


async def check_tls(domain: str) -> list[Finding]:
    try:
        cert, version = await asyncio.to_thread(fetch_certificate, domain)
    except ssl.SSLCertVerificationError as exc:
        return [Finding("tls", "fail", "high", "Certificate failed verification",
                        exc.verify_message or str(exc),
                        "Serve a certificate from a trusted CA that matches this hostname.")]

    findings = []
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days_left = (expires - datetime.now(timezone.utc)).days
    evidence = f"notAfter={cert['notAfter']} ({days_left} days left)"
    if days_left < 14:
        findings.append(Finding("tls-expiry", "fail", "high", "Certificate expires soon",
                                evidence, "Renew it now and check that auto-renewal works."))
    else:
        findings.append(Finding("tls-expiry", "pass", "info", "Certificate is valid", evidence))

    if version in ("TLSv1", "TLSv1.1"):
        findings.append(Finding("tls-version", "fail", "high", f"Old protocol {version}",
                                f"Negotiated {version}", "Disable TLS 1.0 and 1.1."))
    else:
        findings.append(Finding("tls-version", "pass", "info", f"Negotiated {version}",
                                f"Negotiated {version}"))
    return findings


# ---------------------------------------------------------------- HTTP

HEADER_RULES = {
    "strict-transport-security": ("medium", "Tells browsers to use HTTPS only.",
                                  "Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "content-security-policy": ("medium", "Limits where scripts can load from, which blunts XSS.",
                                "Start with Content-Security-Policy-Report-Only and tighten it."),
    "x-content-type-options": ("low", "Stops browsers guessing content types.",
                               "X-Content-Type-Options: nosniff"),
    "referrer-policy": ("low", "Controls how much of your URLs leak to other sites.",
                        "Referrer-Policy: strict-origin-when-cross-origin"),
}


def check_headers(response: httpx.Response) -> list[Finding]:
    findings = []
    for name, (severity, why, fix) in HEADER_RULES.items():
        value = response.headers.get(name)
        if value:
            findings.append(Finding(f"header:{name}", "pass", "info", f"{name} set",
                                    f"{name}: {value}"))
        else:
            findings.append(Finding(f"header:{name}", "fail", severity, f"Missing {name}",
                                    f"No {name} header on {response.url}", f"{why} Add: {fix}"))

    # Clickjacking: either header does the job.
    csp = response.headers.get("content-security-policy", "")
    xfo = response.headers.get("x-frame-options")
    if "frame-ancestors" in csp or xfo:
        evidence = f"x-frame-options: {xfo}" if xfo else "CSP has frame-ancestors"
        findings.append(Finding("clickjacking", "pass", "info", "Framing restricted", evidence))
    else:
        findings.append(Finding("clickjacking", "fail", "medium", "Page can be framed",
                                "No X-Frame-Options and no CSP frame-ancestors",
                                "Add Content-Security-Policy: frame-ancestors 'self'"))
    return findings


def check_cookies(response: httpx.Response) -> list[Finding]:
    findings = []
    for raw in response.headers.get_list("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        attrs = {part.strip().split("=", 1)[0].lower() for part in raw.split(";")[1:]}
        missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in attrs]
        if missing:
            findings.append(Finding(f"cookie:{name}", "fail", "low",
                                    f"Cookie {name} missing {', '.join(missing)}",
                                    f"Set-Cookie: {raw[:120]}",
                                    "Session cookies should be Secure; HttpOnly; SameSite=Lax."))
        else:
            findings.append(Finding(f"cookie:{name}", "pass", "info",
                                    f"Cookie {name} flags set", f"Set-Cookie: {raw[:120]}"))
    return findings


EXPOSED_FILES = {
    "/.git/HEAD": lambda body: body.startswith("ref: refs/"),
    "/.env": lambda body: bool(re.search(r"^[A-Z_]{3,}=", body, re.M)) and "<html" not in body.lower(),
}


async def check_exposed_files(client: httpx.AsyncClient, base: str) -> list[Finding]:
    findings = []
    for path, looks_real in EXPOSED_FILES.items():
        response = await client.get(base + path)
        body = response.text[:2000]
        if response.status_code == 200 and looks_real(body):
            findings.append(Finding(f"exposed:{path}", "fail", "high", f"{path} is public",
                                    f"GET {path} -> 200, starts with {body[:40]!r}",
                                    f"Block {path} in your web server config and rotate any secrets in it."))
        else:
            findings.append(Finding(f"exposed:{path}", "pass", "info", f"{path} not exposed",
                                    f"GET {path} -> {response.status_code}"))
    return findings


async def check_http(domain: str, client: httpx.AsyncClient) -> list[Finding]:
    base = f"https://{domain}"
    response = await client.get(base + "/")
    return (check_headers(response) + check_cookies(response)
            + await check_exposed_files(client, base))


# ---------------------------------------------------------------- running it

async def run_check(name: str, coro) -> list[Finding]:
    """Run one check. If it blows up, record that instead of hiding it."""
    try:
        result = await coro
    except (httpx.HTTPError, OSError, dns.exception.DNSException) as exc:
        return [Finding(name, "error", "info", f"Could not run {name} check",
                        f"{type(exc).__name__}: {exc}")]
    return result if isinstance(result, list) else [result]


SEVERITY_COST = {"high": 25, "medium": 10, "low": 4, "info": 0}


def score(findings: list[Finding]) -> int:
    cost = sum(SEVERITY_COST[f.severity] for f in findings if f.status == "fail")
    return max(0, 100 - cost)


async def scan(domain: str, client: httpx.AsyncClient | None = None) -> dict:
    domain = normalise_domain(domain)
    owns_client = client is None
    client = client or httpx.AsyncClient(timeout=10, follow_redirects=True,
                                         headers={"User-Agent": "mini-scanner/0.1"})
    try:
        results = await asyncio.gather(
            run_check("spf", check_spf(domain)),
            run_check("dmarc", check_dmarc(domain)),
            run_check("caa", check_caa(domain)),
            run_check("tls", check_tls(domain)),
            run_check("http", check_http(domain, client)),
        )
    finally:
        if owns_client:
            await client.aclose()

    findings = [f for group in results for f in group]
    return {
        "domain": domain,
        "score": score(findings),
        "could_not_check": [f.check for f in findings if f.status == "error"],
        "findings": [asdict(f) for f in findings],
    }
