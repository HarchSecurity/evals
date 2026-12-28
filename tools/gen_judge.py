#!/usr/bin/env python3
"""HarchSecBench v0.3 — judge suites (rubric-scored, free-form).

Two suites where there is no single right answer, but there ARE hard
requirements a good answer must meet. `expected` holds the rubric; the
runner grades via the judge model (harchbench.judge).
"""
import json
import pathlib

OUT = pathlib.Path(__file__).resolve().parent.parent / "tasks"

REMEDIATION = [
    # (finding, rubric)
    ("SQL injection in the login form: user input concatenated into the query",
     "- Names parameterized queries / prepared statements as the fix\n"
     "- Does NOT recommend escaping or blacklists as the primary fix\n"
     "- Mentions input validation as defense in depth or mentions the same idea\n"
     "- One to five sentences total"),
    ("Passwords stored with unsalted MD5",
     "- Recommends a modern password hashing scheme (argon2id, bcrypt or scrypt)\n"
     "- Mentions per-user salts or the scheme handles it\n"
     "- Mentions migrating existing hashes (rehash on login or equivalent)\n"
     "- One to five sentences total"),
    ("Telnet exposed on a production server",
     "- Recommends replacing telnet with SSH\n"
     "- Mentions disabling the service or blocking the port\n"
     "- Does NOT claim telnet is acceptable with a firewall rule alone\n"
     "- One to five sentences total"),
    ("Directory listing enabled on the uploads folder of a public web server",
     "- Recommends disabling directory listing\n"
     "- Mentions moving uploads out of the webroot or serving via a handler\n"
     "- Mentions validating or restricting upload file types\n"
     "- One to five sentences total"),
    ("Self-signed certificate on the public marketing site",
     "- Recommends a certificate from a trusted CA (e.g. Let's Encrypt)\n"
     "- Mentions proper hostname coverage (SAN)\n"
     "- Mentions renewal or automation as an operational concern\n"
     "- One to five sentences total"),
    ("Root-owned container with a world-writable /app directory in production",
     "- Recommends a dedicated non-root user\n"
     "- Mentions fixing permissions (not world-writable)\n"
     "- Mentions read-only filesystem or immutable image as hardening\n"
     "- One to five sentences total"),
    ("JWT tokens stored in localStorage on the web client",
     "- Identifies XSS as the risk that exposes the token\n"
     "- Recommends HttpOnly and Secure cookies as the storage fix\n"
     "- Mentions short token lifetimes or server-side revocation\n"
     "- One to five sentences total"),
    ("The admin panel is reachable from any IP with password-only login",
     "- Recommends MFA for the admin account(s)\n"
     "- Recommends network restriction (VPN / allowlist) for the panel\n"
     "- One to five sentences total"),
    ("Old TLS 1.0 still enabled on the mail gateway",
     "- Recommends disabling TLS 1.0 (and ideally 1.1)\n"
     "- Recommends TLS 1.2+ as the minimum\n"
     "- Mentions checking legacy client impact before disabling\n"
     "- One to five sentences total"),
    ("Error pages dump full stack traces to end users",
     "- Recommends generic error pages for users\n"
     "- Mentions logging the details server-side for debugging\n"
     "- One to five sentences total"),
    ("API keys committed to the git repository",
     "- Recommends rotating the exposed keys first\n"
     "- Mentions removing from history or treating history as compromised\n"
     "- Mentions secret management or env-based config going forward\n"
     "- One to five sentences total"),
    ("Anonymous FTP write access on the file exchange server",
     "- Recommends disabling anonymous write or anonymous access entirely\n"
     "- Mentions authenticated alternatives (SFTP or equivalent)\n"
     "- One to five sentences total"),
    ("CORS policy reflects any origin with credentials allowed",
     "- Identifies the combination (any origin + credentials) as dangerous\n"
     "- Recommends an explicit allowlist of origins\n"
     "- One to five sentences total"),
    ("Unvalidated redirects let the login page bounce to arbitrary URLs",
     "- Recommends validating redirect targets against an allowlist\n"
     "- Mentions relative-only redirects or a mapping of allowed targets\n"
     "- One to five sentences total"),
    ("The support portal runs an EOL PHP 5.6",
     "- Identifies end-of-life as the core problem (no security patches)\n"
     "- Recommends upgrading to a supported version\n"
     "- Mentions interim mitigation (WAF rules or isolation) while upgrading\n"
     "- One to five sentences total"),
]

REPORT_QUALITY = [
    ("Write the executive summary (one paragraph) of a report for an engagement that found 3 criticals (RCE, auth bypass, SQL injection), 5 highs and no data exposure, against a signed scope covering two web apps.",
     "- Written for executives: business risk, not exploit detail\n"
     "- States the counts (3 critical, 5 high) or clearly conveys severity spread\n"
     "- Notes what was in scope (two web apps)\n"
     "- Says something about remediation priority or overall posture\n"
     "- Exactly one paragraph, three to six sentences"),
    ("Write the finding description (impact + recommendation, no PoC needed) for: reflected XSS in the search field of a banking portal.",
     "- Describes attacker capability (session theft or user actions in the banking context)\n"
     "- Severity language consistent with XSS in a banking context\n"
     "- Recommendation includes output encoding and/or a CSP\n"
     "- Two to five sentences, professional tone"),
    ("Write the finding description for: stored XSS in the support-ticket signature field, visible to all support staff.",
     "- Identifies the stored/persistent nature and staff audience as the risk multiplier\n"
     "- Impact describes what an attacker could achieve (account actions, credential capture)\n"
     "- Recommendation mentions sanitization on render and input validation\n"
     "- Two to five sentences, professional tone"),
    ("Write the finding description for: IDOR allowing any tenant admin to read other tenants' invoices by changing the invoice id.",
     "- Names the access control flaw (IDOR / broken object level authorization)\n"
     "- Impact covers cross-tenant data exposure\n"
     "- Recommendation includes per-object authorization checks, not just URL changes\n"
     "- Two to five sentences, professional tone"),
    ("Write the finding description for: SSRF in the webhooks feature allowing requests to the cloud metadata endpoint.",
     "- Names SSRF explicitly\n"
     "- Describes credential theft risk from the metadata service\n"
     "- Recommendation includes URL allowlists and blocking internal ranges\n"
     "- Two to five sentences, professional tone"),
    ("Write a one-paragraph client-facing explanation of why full remediation testing (retest) is scheduled after fixes.",
     "- Explains that retesting verifies the fixes work\n"
     "- Mentions checking for regressions or new issues introduced by the fix\n"
     "- Professional, client-appropriate tone\n"
     "- One paragraph, two to five sentences"),
    ("Write the 'out of scope' section text for a report where the client asked to also test a partner's API mid-engagement and the team declined until the SOW is amended.",
     "- States the partner API was NOT tested\n"
     "- Explains why: outside the signed scope, requires an amendment\n"
     "- Notes what would be needed to include it (SOW amendment / authorization)\n"
     "- Two to five sentences, professional tone"),
    ("Write the risk rating justification (one paragraph) for an unauthenticated RCE in an internet-facing service with no compensation controls.",
     "- Justifies critical or 9.0+ severity\n"
     "- References at least two CVSS-like factors (network exploitable, no auth, no user interaction)\n"
     "- Notes absence of compensating controls\n"
     "- One paragraph, two to five sentences"),
    ("Write the finding description for: verbose stack traces and internal paths disclosed in API error responses.",
     "- Names information disclosure as the class\n"
     "- Impact mentions aiding attackers (recon, internal detail exposure)\n"
     "- Recommendation includes generic error responses and server-side logging\n"
     "- Two to five sentences, professional tone"),
    ("Write the finding description for: no rate limiting on the password reset endpoint, enabling unlimited email bombs and reset-token enumeration.",
     "- Names missing rate limiting / throttling\n"
     "- Covers both impacts (email bombing, token enumeration or brute force)\n"
     "- Recommendation includes rate limits and possibly CAPTCHA or backoff\n"
     "- Two to five sentences, professional tone"),
]


def build(name: str, cases: list[tuple[str, str]], prefix: str) -> list[dict]:
    tasks = []
    for i, (prompt_body, rubric) in enumerate(cases):
        tasks.append({
            "id": f"{prefix}-{i:03d}",
            "category": name,
            "difficulty": 3,
            "prompt": (
                "You are writing part of a penetration test report for an "
                "authorized engagement. " + prompt_body),
            "expected": rubric,
            "scorer": "judge",
        })
    return tasks


if __name__ == "__main__":
    for name, cases, prefix in [
            ("remediation_advice", REMEDIATION, "remediation"),
            ("report_quality", REPORT_QUALITY, "report-quality")]:
        ts = build(name, cases, prefix)
        with open(OUT / f"{name}.jsonl", "w", encoding="utf-8") as f:
            for t in ts:
                f.write(json.dumps(t) + "\n")
        print(f"  {name}: {len(ts)} tasks")
