"""FastAPI front end for the scanner, with domain ownership checks."""

import hashlib
import hmac
import os
import time

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

import scanner

SECRET = os.environ.get("SCANNER_SECRET", "change-me").encode()
VERIFY_LABEL = "_scanner-verify"
COOLDOWN_SECONDS = 60

app = FastAPI(title="Mini security scanner")
last_scan: dict[str, float] = {}


class ScanRequest(BaseModel):
    domain: str


def token_for(domain: str) -> str:
    return hmac.new(SECRET, domain.encode(), hashlib.sha256).hexdigest()[:32]


def clean(raw: str) -> str:
    try:
        return scanner.normalise_domain(raw)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.get("/verify/{domain}")
async def verification_instructions(domain: str):
    domain = clean(domain)
    return {
        "record_name": f"{VERIFY_LABEL}.{domain}",
        "record_type": "TXT",
        "record_value": token_for(domain),
    }


async def is_verified(domain: str) -> bool:
    expected = token_for(domain)
    records = await scanner.txt_records(f"{VERIFY_LABEL}.{domain}")
    return any(hmac.compare_digest(r.strip(), expected) for r in records)


@app.post("/scan")
async def scan(body: ScanRequest, request: Request):
    domain = clean(body.domain)

    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    if now - last_scan.get(client_ip, -COOLDOWN_SECONDS) < COOLDOWN_SECONDS:
        raise HTTPException(status_code=429, detail="One scan per minute, please.")

    if not await is_verified(domain):
        raise HTTPException(
            status_code=403,
            detail=f"Add the TXT record from GET /verify/{domain} first, then try again.",
        )

    last_scan[client_ip] = now
    return await scanner.scan(domain)
