# Web Vulnerability Scan Report

- **Target:** `https://example.com`
- **Final URL:** `https://example.com`
- **HTTP status:** 200
- **Scanned at:** 2026-12-25 07:08:56 UTC
- **Overall risk:** **HIGH**

## Summary

| Severity | Count |
|---|---|
| CRITICAL | 0 |
| HIGH | 1 |
| MEDIUM | 2 |
| LOW | 2 |
| INFO | 1 |

## TLS

- **Protocol:** TLSv1.3
- **Certificate expires:** 2027-02-22 23:53:08 UTC (59 days remaining)
- **Cipher:** TLS_AES_256_GCM_SHA384

## Findings

### [HIGH] Content-Security-Policy header is missing

- **Risk:** Without CSP, the browser has no policy restricting which scripts, styles, frames, or other resources may load. This increases the impact of XSS and data-injection bugs.
- **Fix:** Define a CSP appropriate for the application. At minimum include a default-src policy and frame-ancestors. Test in Report-Only mode first, then enforce.
- **Evidence:** No Content-Security-Policy header was present in the final response.

### [MEDIUM] X-Frame-Options header is missing

- **Risk:** The page does not explicitly prevent framing. An attacker may embed it in a hidden frame and trick users into clicking controls (clickjacking).
- **Fix:** Send X-Frame-Options: DENY or SAMEORIGIN. Prefer CSP frame-ancestors as the modern control and keep XFO for older browsers.
- **Evidence:** No X-Frame-Options header was present, and CSP frame-ancestors was also absent.

### [MEDIUM] Strict-Transport-Security header is missing

- **Risk:** Browsers are not told to use HTTPS exclusively. Users on untrusted networks may be exposed to SSL-stripping or protocol downgrade attacks.
- **Fix:** Send HSTS on HTTPS responses, for example: Strict-Transport-Security: max-age=63072000; includeSubDomains. Deploy after HTTPS is stable.
- **Evidence:** No Strict-Transport-Security header was present on the HTTPS response.

### [LOW] X-Content-Type-Options header is missing

- **Risk:** Browsers may sniff response content and treat a non-script file as executable script, which can turn a file-upload or text response into XSS.
- **Fix:** Send X-Content-Type-Options: nosniff.
- **Evidence:** No X-Content-Type-Options header was present.

### [LOW] Referrer-Policy header is missing

- **Risk:** The browser may send full referrer URLs to third parties, leaking paths or query parameters that contain sensitive information.
- **Fix:** Send a restrictive policy such as Referrer-Policy: strict-origin-when-cross-origin or no-referrer.
- **Evidence:** No Referrer-Policy header was present.

### [INFO] Permissions-Policy header is missing

- **Risk:** Browser features such as camera, microphone, and geolocation are not explicitly restricted, so embedded third-party content may request more capabilities than intended.
- **Fix:** Send a Permissions-Policy that disables features the application does not use.
- **Evidence:** No Permissions-Policy header was present.

## Checked scope

- Response headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- TLS certificate expiry and negotiated protocol/cipher
- Basic banner leakage: Server, X-Powered-By
- No crawling, exploitation, authentication, or business-logic testing was performed.

