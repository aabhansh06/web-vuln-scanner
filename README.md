# web-vuln-scanner

A single-file, non-intrusive web security scanner written in pure Python.
It checks the live HTTP response of a target URL for missing or weak security
headers and verifies the TLS certificate expiry, negotiated protocol, and
cipher strength.

No third-party libraries. No configuration files. No fake output.
Every finding in the report comes from a real request sent to the target.

---

## Repository layout

    web-vuln-scanner/
    ├── web_vuln_scanner.py    # the entire tool (single file)
    └── README.md              # this file

There are no other files, no `templates/`, no `static/`, no `requirements.txt`.

---

## Requirements

- Python 3.8 or newer
- Outbound HTTPS access from the machine running the scan
- Nothing else. The tool uses only the Python standard library:
  `urllib.request`, `ssl`, `socket`, `argparse`, `re`, `json`, `datetime`.

---

## Installation

    git clone https://github.com/<your-username>/web-vuln-scanner.git
    cd web-vuln-scanner

No `pip install` step is required.

---

## Usage

Run a scan against any URL you own or have written permission to test:

    python web_vuln_scanner.py https://example.com

Save the Markdown report to a file:

    python web_vuln_scanner.py https://example.com > report.md

Adjust the network timeout (default is 10 seconds):

    python web_vuln_scanner.py https://example.com --timeout 15

Exit codes:

- `0` — scan completed with no CRITICAL or HIGH findings
- `1` — scan completed and at least one CRITICAL or HIGH finding was reported
- `2` — input error or the target could not be reached

The exit codes make the tool usable inside a CI job or a monitoring script.

---

## What the scanner checks

### HTTP security headers

The scanner reads the actual response headers returned by the target and
evaluates each one independently:

| Header                     | What is checked                                                                 |
|----------------------------|---------------------------------------------------------------------------------|
| Content-Security-Policy    | Header presence, and whether `frame-ancestors` is defined                     |
| X-Frame-Options            | Header presence, and whether the value is `DENY` or `SAMEORIGIN`               |
| Strict-Transport-Security  | Header presence on HTTPS, `max-age` value, `includeSubDomains` directive       |
| X-Content-Type-Options     | Header presence, and whether the value is exactly `nosniff`                    |
| Referrer-Policy            | Header presence                                                                 |
| Permissions-Policy         | Header presence                                                                 |
| Server                     | Whether the banner exposes a version number                                    |
| X-Powered-By               | Whether the header reveals the technology stack                                |

Each missing or weak header is reported with a severity, a plain-English risk
explanation, a remediation instruction, and the evidence that led to the finding.

### TLS certificate and connection

For HTTPS targets, the scanner opens a real TLS connection using
`ssl.create_default_context()` and reads the peer certificate with
`ssl.getpeercert()`. From that it reports:

- Certificate expiry date and days remaining
- Negotiated TLS protocol version
- Negotiated cipher name and strength in bits
- A finding if the certificate is already expired, expires within 7 days, or
  expires within 30 days
- A finding if the negotiated protocol is below TLS 1.2
- A finding if the negotiated cipher is weaker than 128 bits

If the TLS handshake fails (bad chain, expired certificate, network
interception), the scanner reports the actual error message returned by
Python's SSL layer.

### HTTPS enforcement

If the final URL after redirects is plain HTTP, the scanner reports the site
is not served over HTTPS as a HIGH finding.

---

## Severity model

Every finding carries one of five severities:

| Severity | Meaning                                                                     |
|----------|-----------------------------------------------------------------------------|
| CRITICAL | Immediate risk. Certificate expired or expiring within 7 days.              |
| HIGH     | Significant exposure. Missing CSP, missing HSTS, no HTTPS, obsolete TLS.    |
| MEDIUM   | Weak or partial protection. Short HSTS max-age, missing X-Frame-Options.    |
| LOW      | Informational hardening. Missing Referrer-Policy, banner leakage, etc.      |
| INFO     | Observation with no direct risk. Missing Permissions-Policy.                |

The overall risk in the report is the highest severity present in the findings.

---

## How the report is structured

The scanner prints a Markdown report to stdout. Every report contains:

1. **Header metadata**
   - Target URL as provided
   - Final URL after redirects
   - HTTP status code
   - Scan timestamp in UTC
   - Overall risk level

2. **Summary table**
   - A count of findings for each severity level

3. **TLS section**
   - Protocol, certificate expiry date with days remaining, and cipher name
   - If TLS could not be established, the actual error text is shown

4. **Findings section**
   - Sorted by severity (CRITICAL first, INFO last)
   - Each finding has:
     - Title
     - `Risk` — why the finding matters, in plain English
     - `Fix` — the concrete configuration change that resolves it
     - `Evidence` — what the server actually returned that triggered the finding

5. **Checked scope**
   - A plain statement of what the scanner did and did not test

There is no hardcoded sample output inside the tool. The report is generated
from the live response every time it runs.

---

## Example workflow

Step 1 — Scan a site you own:

    python web_vuln_scanner.py https://your-site.example

Step 2 — Read the Markdown output in the terminal, or redirect it to a file:

    python web_vuln_scanner.py https://your-site.example > scan-2026-01-15.md

Step 3 — Share the file with the developer or hosting team. Each finding
includes the fix, so the recipient does not need to interpret raw header names.

Step 4 — Re-run after fixes to confirm the findings are cleared:

    python web_vuln_scanner.py https://your-site.example

---

## Scope and limitations

This tool is deliberately narrow. It:

- Reads only the response returned to a single unauthenticated request
- Does not crawl links, forms, or JavaScript-rendered content
- Does not attempt authentication
- Does not exploit, fuzz, or test business logic
- Does not check subdomains unless you pass one explicitly
- Does not guarantee that every header recommendation applies to your
  application; some headers need values tuned to the site

If you need coverage beyond HTTP headers and TLS configuration, that is a
different tool with a different scope. This scanner does one job accurately.

---

## Authorization notice

Only scan systems that you own, or that you have explicit written permission
to test. Scanning third-party infrastructure without authorization may
violate computer misuse laws in your jurisdiction. The scanner does not
attempt to hide itself, and the target's logs will record the request.

---

## Design decisions

- **Standard library only.** No pip dependencies means the tool runs anywhere
  Python 3.8+ is available, including locked-down CI runners.
- **Single file.** Everything is in `web_vuln_scanner.py`. Reading the file
  end to end is enough to understand the entire tool.
- **Real checks only.** Every finding is derived from a live response. There
  are no hardcoded example findings or fallback placeholders.
- **Plain-English output.** Every finding explains the risk and the fix in
  language a non-specialist can act on, because the report is meant to be
  handed to a developer or a client, not just read by the scanner author.

---

## License

Add a license of your choice at the root of the repo if you plan to publish
it. MIT is a reasonable default for a tool of this size.
