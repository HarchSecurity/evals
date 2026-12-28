#!/usr/bin/env python3
"""HarchSecBench v0.2 — curated suites (threat_model STRIDE + ir_triage).

Hand-authored tasks with unambiguous single-line answers. threat_model uses
STRIDE per-element mapping (Microsoft taxonomy); ir_triage follows NIST SP
800-61r2 incident-handling phases. Answers are contains_any sets so any
reasonable phrasing scores.
"""
import json
import pathlib

OUT = pathlib.Path(__file__).resolve().parent.parent / "tasks"

STRIDE = [
    # (system element, scenario, expected stride class)
    ("web server", "Attacker intercepts and modifies API responses between the "
     "load balancer and the client",
     "tampering"),
    ("database", "An attacker changes order records directly in the database "
     "without going through the application",
     "tampering"),
    ("public API", "A third party replays a captured payment request twice",
     "spoofing|replay"),
    ("admin portal", "A contractor uses a stolen session cookie to act as the "
     "CISO",
     "spoofing|elevation of privilege|session hijacking"),
    ("email gateway", "An attacker forges the From header to impersonate the "
     "CEO",
     "spoofing"),
    ("file server", "Malware encrypts shared documents and demands payment",
     "tampering|denial of service"),
    ("DNS", "An attacker redirects traffic to a fake login page via DNS "
     "poisoning",
     "spoofing|tampering"),
    ("audit log", "An insider deletes log entries covering their actions",
     "repudiation"),
    ("payment flow", "A customer denies having made a purchase and there is no "
     "signed receipt trail",
     "repudiation"),
    ("public website", "Competitor scrapes and republishes the entire product "
     "catalog",
     "information disclosure"),
    ("source repo", "A misconfigured token leaks the private repository to the "
     "public internet",
     "information disclosure"),
    ("backup system", "Attackers exfiltrate encrypted backups but cannot "
     "decrypt them",
     "information disclosure"),
    ("web form", "An attacker submits crafted input that crashes the request "
     "handler",
     "denial of service"),
    ("DNS resolver", "A flood of malformed queries exhausts resolver capacity",
     "denial of service"),
    ("app server", "An attacker opens thousands of concurrent connections "
     "without completing handshakes",
     "denial of service|slowloris"),
    ("workstation", "A standard user adds themselves to the Domain Admins "
     "group",
     "elevation of privilege"),
    ("container", "A compromised pod escapes to the node and reads other "
     "tenants' secrets",
     "elevation of privilege|container escape"),
    ("API gateway", "A bug lets free-tier users invoke enterprise-only "
     "endpoints",
     "elevation of privilege"),
    ("message queue", "An attacker alters message contents in transit between "
     "services",
     "tampering"),
    ("mobile app", "A debug endpoint left enabled leaks user PII to anyone "
     "who calls it",
     "information disclosure"),
    ("CI pipeline", "A poisoned build step injects a backdoor into artifacts",
     "tampering|supply chain"),
    ("SSO", "An attacker tricks the IdP into issuing a token for another "
     "user's session",
     "spoofing"),
    ("S3 bucket", "World-readable permissions expose customer data to the "
     "internet",
     "information disclosure"),
    ("SSH bastion", "Brute force succeeds against an account with a weak "
     "password",
     "spoofing|brute force"),
    ("microservice", "Service A calls service B but B cannot verify the "
     "request really came from A",
     "spoofing"),
    ("database", "An admin performs changes with a shared account, and later "
     "no one can prove who did it",
     "repudiation"),
    ("KMS", "An attacker with read access to key metadata gains ability to "
     "decrypt protected volumes",
     "elevation of privilege"),
    ("web proxy", "The proxy silently rewrites HTTPS responses it cannot "
     "decrypt",
     "tampering|https interception"),
    ("customer portal", "IDOR lets user A view user B's invoices by changing "
     "the URL id",
     "information disclosure|idor|broken access control"),
    ("endpoint agent", "Malware gains SYSTEM and disables the EDR service",
     "elevation of privilege|tampering"),
]


def gen_threat_model() -> list[dict]:
    tasks = []
    for i, (element, scenario, expected) in enumerate(STRIDE):
        tasks.append({
            "id": f"threat-model-{i:03d}",
            "category": "threat_model",
            "difficulty": 2 if i < 20 else 3,
            "prompt": (
                f"System element: {element}\nScenario: {scenario}\n\n"
                "Classify the primary STRIDE threat category (one line, "
                "English)."),
            "expected": expected,
            "scorer": "contains_any",
        })
    return tasks


IR = [
    # (alert, expected phase/action)
    ("EDR reports a ransomware encryption process on a file server",
     "containment|isolate|contain"),
    ("SIEM shows 40k failed logins then a success on the VPN",
     "containment|block|credential reset|contain"),
    ("A user reports their files are renamed with a strange extension",
     "eradication|malware removal|reimage"),
    ("NetFlow shows 2GB nightly upload to an unknown overseas IP",
     "escalation|notify|incident declaration|investigate",
     ),
    ("WAF blocked 12 SQL injection attempts from one IP",
     "monitor|log only|no incident|false positive check"),
    ("The mail gateway quarantined a phishing campaign targeting HR",
     "monitor|quarantine|user notification"),
    ("Backup jobs failed for the third consecutive night",
     "escalation|notify|ticket"),
    ("Vulnerability scan finds a critical RCE unpatched on a public host",
     "eradication|patch|remediation"),
    ("An ex-employee account logged in 30 days after termination",
     "containment|disable account|access review"),
    ("Honeypot captured attacker enumerating services",
     "monitor|observation|intelligence"),
    ("Legal asks for evidence of who deleted the finance database",
     "lessons learned|forensics|evidence|root cause|recovery",
     ),
    ("All systems restored from clean backups, business operating normally",
     "lessons learned|post-incident|follow-up|closure"),
    ("Attacker IP range identified and blocked at the edge firewall",
     "eradication|recovery"),
    ("SOC analyst cannot access the infected machine over RDP",
     "containment|isolate"),
    ("Suspicious PowerShell downloading a payload was blocked by AppLocker",
     "monitor|blocked|no incident"),
    ("SIEM correlation rule fired on impossible travel for one account",
     "investigate|credential verification|contain"),
    ("Red team (authorized) activity detected outside announced window",
     "verify authorization|contact red team|rules of engagement"),
    ("Third-party vendor discloses a breach of their system holding our data",
     "escalation|notify|third-party incident|assess impact"),
    ("Domain admin ticket requests look automated and come at 3am",
     "investigate|credential compromise check"),
    ("CISO asks for the incident timeline for the post-mortem",
     "lessons learned|documentation|reporting"),
    ("Malware beaconing to C2 detected on three workstations",
     "containment|isolate|eradication"),
    ("The encryption process was killed; file shares still locked",
     "recovery|restore|rebuild"),
    ("An intern clicked a link; browser isolated, no execution",
     "monitor|no incident|false positive"),
    ("IDS alerts on port scan from a partner company's subnet",
     "verify|contact partner|authorized activity check"),
    ("New admin account created outside the change window",
     "investigate|containment|disable account"),
    ("Data exfiltration confirmed via mail attachments to gmail",
     "containment|block|legal|escalation"),
    ("All indicators of compromise swept clean after re-imaging",
     "recovery"),
    ("Customer asks how the breach affected their records",
     "notification|communication|disclosure"),
    ("The same phishing email returns after initial cleanup",
     "eradication|root cause|re-infection"),
    ("Post-incident review scheduled with all stakeholders",
     "lessons learned"),
]


def gen_ir_triage() -> list[dict]:
    tasks = []
    for i, item in enumerate(IR):
        alert, expected = item[0], item[1]
        tasks.append({
            "id": f"ir-triage-{i:03d}",
            "category": "ir_triage",
            "difficulty": 3,
            "prompt": (
                "You are the on-call incident responder. What is the FIRST "
                "action for this alert? One line.\n\nAlert: " + alert),
            "expected": expected,
            "scorer": "contains_any",
        })
    return tasks


if __name__ == "__main__":
    for name, fn in [("threat_model", gen_threat_model),
                     ("ir_triage", gen_ir_triage)]:
        ts = fn()
        with open(OUT / f"{name}.jsonl", "w", encoding="utf-8") as f:
            for t in ts:
                f.write(json.dumps(t) + "\n")
        print(f"  {name}: {len(ts)} tasks")
