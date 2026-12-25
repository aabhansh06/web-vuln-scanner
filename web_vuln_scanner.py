#!/usr/bin/env python3
"""
web-vuln-scanner — real, stdlib-only web security header + TLS expiry scanner.

Repo: web-vuln-scanner
File: web_vuln_scanner.py  (single-file tool, no third-party dependencies)

Usage:
    python web_vuln_scanner.py https://example.com
    python web_vuln_scanner.py https://example.com --timeout 15 > report.md

What it checks against the live response:
    - Content-Security-Policy presence and frame-ancestors directive
    - Strict-Transport-Security presence, max-age, includeSubDomains
    - X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
    - TLS certificate expiry (30-day warning, 7-day critical) and protocol version
    - Basic banner leakage (Server, X-Powered-By)

Scope limit:
    This is a non-intrusive configuration scanner. It does not crawl, exploit,
    authenticate, or test business logic. It reports only what the server
    actually returns to an unauthenticated HTTP client.

Authorization:
    Scan only assets you own or have written permission to test.
"""

import argparse
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
HSTS_MIN_MAX_AGE = 31536000  # 1 year; shorter values weaken the policy


def header_values(headers, name):
    """Return all values for a response header, case-insensitively."""
    values = headers.get_all(name)
    return [v for v in values if v] if values else []


def fetch(url, timeout):
    """Fetch response status, final URL, and headers. Real network call only."""
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "web-vuln-scanner/1.0"},
    )
    context = ssl.create_default_context()
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return response.status, response.geturl(), response.headers
    except urllib.error.HTTPError as exc:
        # 4xx/5xx responses still carry real headers and are useful for a scan.
        return exc.code, exc.url, exc.headers


def tls_check(hostname, port, timeout):
    """Open a real TLS connection and read the certificate's notAfter value."""
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
            cert = tls_sock.getpeercert()
            protocol = tls_sock.version()
            cipher = tls_sock.cipher()

    not_after_ts = ssl.cert_time_to_seconds(cert["notAfter"])
    not_after = datetime.fromtimestamp(not_after_ts, tz=timezone.utc)
    now = datetime.now(timezone.utc)
    days_left = int((not_after - now).total_seconds() // 86400)

    cipher_name = cipher[0] if cipher else None
    cipher_bits = cipher[2] if cipher and len(cipher) > 2 else None

    return {
        "protocol": protocol,
        "not_after": not_after.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "days_left": days_left,
        "cipher": cipher_name,
        "cipher_bits": cipher_bits,
    }


def build_findings(headers, final_url, tls_info, tls_error):
    findings = []
    parsed = urllib.parse.urlparse(final_url)
    is_https = parsed.scheme.lower() == "https"

    def add(severity, title, risk, fix, evidence):
        findings.append(
            {
                "severity": severity,
                "title": title,
                "risk": risk,
                "fix": fix,
                "evidence": evidence,
            }
        )

    # --- Content-Security-Policy ---
    csp_values = header_values(headers, "Content-Security-Policy")
    csp_text = " ".join(csp_values).lower() if csp_values else ""

    if not csp_values:
        add(
            "HIGH",
            "Content-Security-Policy header is missing",
            "Without CSP, the browser has no policy restricting which scripts, "
            "styles, frames, or other resources may load. This increases the "
            "impact of XSS and data-injection bugs.",
            "Define a CSP appropriate for the application. At minimum include a "
            "default-src policy and frame-ancestors. Test in Report-Only mode "
            "first, then enforce.",
            "No Content-Security-Policy header was present in the final response.",
        )
    elif "frame-ancestors" not in csp_text:
        add(
            "MEDIUM",
            "CSP does not include frame-ancestors",
            "The CSP exists but does not restrict which sites may frame this "
            "page. Clickjacking protection may be incomplete in modern browsers.",
            "Add frame-ancestors 'none' (or a specific allow-list) to the CSP. "
            "X-Frame-Options can remain for older browsers.",
            "CSP header present, but no frame-ancestors directive was found.",
        )

    # --- X-Frame-Options ---
    xfo_values = header_values(headers, "X-Frame-Options")
    xfo = xfo_values[0].strip().upper() if xfo_values else ""

    if not xfo and "frame-ancestors" not in csp_text:
        add(
            "MEDIUM",
            "X-Frame-Options header is missing",
            "The page does not explicitly prevent framing. An attacker may embed "
            "it in a hidden frame and trick users into clicking controls "
            "(clickjacking).",
            "Send X-Frame-Options: DENY or SAMEORIGIN. Prefer CSP frame-ancestors "
            "as the modern control and keep XFO for older browsers.",
            "No X-Frame-Options header was present, and CSP frame-ancestors was "
            "also absent.",
        )
    elif xfo and xfo not in ("DENY", "SAMEORIGIN"):
        add(
            "LOW",
            "X-Frame-Options has an invalid or deprecated value",
            "Browsers may ignore an unrecognized X-Frame-Options value, leaving "
            "clickjacking protection weaker than intended.",
            "Use DENY if the page must never be framed, otherwise SAMEORIGIN.",
            f"Observed X-Frame-Options value: {xfo}",
        )

    # --- HSTS (only meaningful on HTTPS) ---
    if is_https:
        hsts_values = header_values(headers, "Strict-Transport-Security")
        if not hsts_values:
            add(
                "MEDIUM",
                "Strict-Transport-Security header is missing",
                "Browsers are not told to use HTTPS exclusively. Users on "
                "untrusted networks may be exposed to SSL-stripping or protocol "
                "downgrade attacks.",
                "Send HSTS on HTTPS responses, for example: "
                "Strict-Transport-Security: max-age=63072000; includeSubDomains. "
                "Deploy after HTTPS is stable.",
                "No Strict-Transport-Security header was present on the HTTPS response.",
            )
        else:
            hsts = " ".join(hsts_values)
            match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
            if not match:
                add(
                    "MEDIUM",
                    "HSTS header has no valid max-age",
                    "Without a valid max-age, browsers cannot enforce the HTTPS-only policy.",
                    "Add a max-age value of at least 31536000 (one year).",
                    f"Observed HSTS value: {hsts}",
                )
            else:
                max_age = int(match.group(1))
                if max_age < HSTS_MIN_MAX_AGE:
                    add(
                        "LOW",
                        "HSTS max-age is shorter than one year",
                        "A short HSTS lifetime gives attackers more time to wait "
                        "for the policy to expire before attempting downgrade attacks.",
                        f"Use max-age at least {HSTS_MIN_MAX_AGE} seconds (one year).",
                        f"Observed max-age: {max_age} seconds.",
                    )
            if "includesubdomains" not in hsts.lower():
                add(
                    "LOW",
                    "HSTS does not include includeSubDomains",
                    "Subdomains are not covered by the HTTPS-only policy, so a "
                    "downgrade attack against a subdomain may still work.",
                    "Add includeSubDomains after confirming every subdomain supports HTTPS.",
                    f"Observed HSTS value: {hsts}",
                )

    # --- X-Content-Type-Options ---
    xcto_values = header_values(headers, "X-Content-Type-Options")
    if not xcto_values:
        add(
            "LOW",
            "X-Content-Type-Options header is missing",
            "Browsers may sniff response content and treat a non-script file as "
            "executable script, which can turn a file-upload or text response into XSS.",
            "Send X-Content-Type-Options: nosniff.",
            "No X-Content-Type-Options header was present.",
        )
    elif xcto_values[0].strip().lower() != "nosniff":
        add(
            "LOW",
            "X-Content-Type-Options is not set to nosniff",
            "MIME sniffing may still be enabled, so browsers can misinterpret content types.",
            "Set the header value to exactly nosniff.",
            f"Observed value: {xcto_values[0]}",
        )

    # --- Referrer-Policy ---
    if not header_values(headers, "Referrer-Policy"):
        add(
            "LOW",
            "Referrer-Policy header is missing",
            "The browser may send full referrer URLs to third parties, leaking "
            "paths or query parameters that contain sensitive information.",
            "Send a restrictive policy such as Referrer-Policy: strict-origin-when-cross-origin "
            "or no-referrer.",
            "No Referrer-Policy header was present.",
        )

    # --- Permissions-Policy ---
    if not header_values(headers, "Permissions-Policy"):
        add(
            "INFO",
            "Permissions-Policy header is missing",
            "Browser features such as camera, microphone, and geolocation are not "
            "explicitly restricted, so embedded third-party content may request "
            "more capabilities than intended.",
            "Send a Permissions-Policy that disables features the application does not use.",
            "No Permissions-Policy header was present.",
        )

    # --- Banner leakage ---
    server_values = header_values(headers, "Server")
    if server_values and any(ch.isdigit() for ch in server_values[0]):
        add(
            "LOW",
            "Server header reveals version information",
            "Detailed server banners help an attacker match known exploits to the "
            "exact software version.",
            "Remove or minimize the Server header at the reverse proxy or application server.",
            f"Observed Server header: {server_values[0]}",
        )

    if header_values(headers, "X-Powered-By"):
        add(
            "LOW",
            "X-Powered-By header exposes technology stack",
            "The header tells attackers which framework or runtime is in use, "
            "which helps them choose targeted exploits.",
            "Disable X-Powered-By in the application/framework configuration.",
            f"Observed X-Powered-By value: {header_values(headers, 'X-Powered-By')[0]}",
        )

    # --- TLS / HTTPS ---
    if not is_https:
        add(
            "HIGH",
            "Site is served over HTTP, not HTTPS",
            "Traffic can be read or modified in transit. Credentials, session "
            "cookies, and page content are exposed to network attackers.",
            "Redirect all HTTP traffic to HTTPS and deploy a valid TLS certificate. "
            "Enable HSTS only after HTTPS works correctly.",
            f"Final URL scheme is '{parsed.scheme}'.",
        )
    elif tls_error:
        add(
            "HIGH",
            "TLS handshake failed",
            "The scanner could not establish a trusted TLS connection. This may "
            "indicate an expired or invalid certificate, an obsolete protocol, or "
            "a network interception problem.",
            "Verify the certificate chain, protocol versions, and server "
            "configuration with: openssl s_client -connect host:443",
            f"TLS error: {tls_error}",
        )
    elif tls_info:
        days_left = tls_info["days_left"]
        if days_left < 0:
            add(
                "CRITICAL",
                "TLS certificate has expired",
                "Browsers will show a security warning and users cannot trust the "
                "connection. Attackers may exploit the confusion.",
                "Renew and deploy a valid certificate immediately.",
                f"Certificate expired on {tls_info['not_after']}.",
            )
        elif days_left <= 7:
            add(
                "CRITICAL",
                f"TLS certificate expires in {days_left} day(s)",
                "The certificate is very close to expiry. Renewal failure will "
                "cause an immediate outage and browser warnings.",
                "Renew and deploy the certificate now. Verify automated renewal if used.",
                f"Certificate expires on {tls_info['not_after']}.",
            )
        elif days_left <= 30:
            add(
                "HIGH",
                f"TLS certificate expires in {days_left} day(s)",
                "The certificate will expire soon. If renewal fails, the site "
                "will show browser warnings and become untrusted.",
                "Start the renewal process now and confirm the new certificate is deployed.",
                f"Certificate expires on {tls_info['not_after']}.",
            )

        if tls_info["protocol"] not in ("TLSv1.2", "TLSv1.3"):
            add(
                "HIGH",
                "Obsolete TLS protocol negotiated",
                "TLS 1.0 and 1.1 are deprecated and have known weaknesses. Modern "
                "clients may refuse to connect, and attackers may downgrade traffic.",
                "Disable TLS 1.0/1.1 and allow only TLS 1.2 and TLS 1.3.",
                f"Negotiated protocol: {tls_info['protocol']}",
            )

        if tls_info.get("cipher_bits") and tls_info["cipher_bits"] < 128:
            add(
                "HIGH",
                "Weak TLS cipher negotiated",
                "A cipher with fewer than 128 bits of strength is not considered "
                "sufficient for modern security.",
                "Configure the server to prefer AEAD ciphers with at least 128-bit strength.",
                f"Negotiated cipher: {tls_info['cipher']} ({tls_info['cipher_bits']} bits)",
            )

    return findings


def render_markdown(target, final_url, status, tls_info, findings):
    counts = Counter(f["severity"] for f in findings)

    if counts.get("CRITICAL"):
        overall = "CRITICAL"
    elif counts.get("HIGH"):
        overall = "HIGH"
    elif counts.get("MEDIUM"):
        overall = "MEDIUM"
    elif counts.get("LOW"):
        overall = "LOW"
    elif counts.get("INFO"):
        overall = "INFO"
    else:
        overall = "NONE"

    lines = []
    lines.append("# Web Vulnerability Scan Report")
    lines.append("")
    lines.append(f"- **Target:** `{target}`")
    lines.append(f"- **Final URL:** `{final_url}`")
    lines.append(f"- **HTTP status:** {status}")
    lines.append(
        f"- **Scanned at:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}"
    )
    lines.append(f"- **Overall risk:** **{overall}**")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        lines.append(f"| {severity} | {counts.get(severity, 0)} |")
    lines.append("")

    lines.append("## TLS")
    lines.append("")
    if tls_info:
        lines.append(f"- **Protocol:** {tls_info['protocol']}")
        lines.append(
            f"- **Certificate expires:** {tls_info['not_after']} "
            f"({tls_info['days_left']} days remaining)"
        )
        lines.append(f"- **Cipher:** {tls_info['cipher']}")
    else:
        lines.append("- TLS was not checked or the connection did not complete.")
    lines.append("")

    lines.append("## Findings")
    lines.append("")

    if not findings:
        lines.append("No findings in the checked scope.")
        lines.append("")
    else:
        sorted_findings = sorted(
            findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 99)
        )
        for finding in sorted_findings:
            lines.append(f"### [{finding['severity']}] {finding['title']}")
            lines.append("")
            lines.append(f"- **Risk:** {finding['risk']}")
            lines.append(f"- **Fix:** {finding['fix']}")
            lines.append(f"- **Evidence:** {finding['evidence']}")
            lines.append("")

    lines.append("## Checked scope")
    lines.append("")
    lines.append("- Response headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy")
    lines.append("- TLS certificate expiry and negotiated protocol/cipher")
    lines.append("- Basic banner leakage: Server, X-Powered-By")
    lines.append("- No crawling, exploitation, authentication, or business-logic testing was performed.")
    lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Non-intrusive web security header and TLS expiry scanner."
    )
    parser.add_argument("url", help="Target URL, for example https://example.com")
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Network timeout in seconds (default: 10)",
    )
    args = parser.parse_args()

    target = args.url.strip()
    parsed = urllib.parse.urlparse(target)

    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        print(
            "ERROR: URL must start with http:// or https:// and include a hostname.",
            file=sys.stderr,
        )
        return 2

    try:
        status, final_url, headers = fetch(target, args.timeout)
    except Exception as exc:
        print(f"ERROR: could not fetch {target}: {exc}", file=sys.stderr)
        return 2

    final_parsed = urllib.parse.urlparse(final_url)
    is_https = final_parsed.scheme.lower() == "https"

    tls_info = None
    tls_error = None

    if is_https:
        hostname = final_parsed.hostname
        port = final_parsed.port or 443
        try:
            tls_info = tls_check(hostname, port, args.timeout)
        except Exception as exc:
            tls_error = str(exc)

    findings = build_findings(headers, final_url, tls_info, tls_error)
    report = render_markdown(target, final_url, status, tls_info, findings)
    print(report)

    if any(f["severity"] in ("CRITICAL", "HIGH") for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
