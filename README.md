# mini-security-scanner

A small website security scanner in Python and FastAPI. It is the companion code for my tutorial *Build a Website Security Scanner with Python and FastAPI*, and a stripped-down version of the ideas behind [ReconTitan](https://github.com/D3v4nshPat3l/ReconTitan).

Every finding carries the evidence that produced it, and a check that couldn't run is reported as an error instead of quietly passing.

## What it checks

- **DNS:** SPF, DMARC and CAA records
- **TLS:** certificate validity and expiry, negotiated protocol version
- **Headers:** HSTS, Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, clickjacking protection
- **Cookies:** Secure, HttpOnly and SameSite flags
- **Exposed files:** `/.git/HEAD` and `/.env`, with checks that ignore "soft 404" pages

## Run it

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest -q
```

Scan from the command line:

```bash
python -c "import asyncio, scanner, json; print(json.dumps(asyncio.run(scanner.scan('example.com')), indent=2))"
```

Or start the API:

```bash
export SCANNER_SECRET="a-long-random-string"   # Windows: set SCANNER_SECRET=...
uvicorn main:app --reload
```

Then open http://127.0.0.1:8000/docs.

## Ownership check

The API only scans a domain after you prove you control it:

1. `GET /verify/<domain>` returns a TXT record name and value.
2. Publish that TXT record in your DNS.
3. `POST /scan` with `{"domain": "<domain>"}`.

Each client is limited to one scan per minute.

## Use responsibly

Only scan domains you own or have written permission to test.

## License

MIT
