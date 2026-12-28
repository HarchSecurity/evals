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
    # ---- v0.3 pool extension (50 more) ----
    ("API gateway", "Rate-limit headers are stripped by a buggy middleware",
     "denial of service"),
    ("kafka cluster", "A consumer reads messages from a topic it was never granted",
     "information disclosure|broken access control"),
    ("git server", "A push hook silently rewrites commits to embed a keylogger",
     "tampering|supply chain"),
    ("identity provider", "Refresh tokens never expire and cannot be revoked",
     "spoofing|elevation of privilege"),
    ("payment gateway", "Duplicate order ids allow charging a card twice",
     "repudiation|tampering"),
    ("storage bucket", "Presigned URLs are generated without expiry",
     "information disclosure"),
    ("web app", "An attacker locks out every account by spamming password resets",
     "denial of service"),
    ("vpn concentrator", "Legacy users still authenticate with MSCHAPv2",
     "spoofing"),
    ("container registry", "Anyone can overwrite the production image tag",
     "tampering|supply chain"),
    ("service mesh", "mTLS is disabled between services 'for debugging'",
     "spoofing|information disclosure"),
    ("customer db", "An analyst exports the full user table to a personal laptop",
     "information disclosure"),
    ("auth service", "Password reset tokens are logged in plaintext",
     "information disclosure"),
    ("job scheduler", "Any user can submit jobs that run as root",
     "elevation of privilege"),
    ("web session", "Session ids are predictable sequential integers",
     "spoofing|session hijacking"),
    ("file upload", "Uploads are served from the same origin as the app",
     "elevation of privilege|xss|tampering"),
    ("mail server", "Outbound spam floods the queue and delays all delivery",
     "denial of service"),
    ("cloud metadata", "SSRF lets the app read instance credentials",
     "information disclosure|ssrf"),
    ("log pipeline", "Logs are truncated at 4KB, dropping forensic evidence",
     "repudiation"),
    ("mobile backend", "A debug flag in production disables authentication",
     "spoofing|broken access control"),
    ("waf", "An attacker bypasses rules with chunked transfer encoding",
     "tampering"),
    ("certificate authority", "A misissued wildcard cert goes unnoticed for months",
     "spoofing"),
    ("pub/sub", "Messages are delivered to subscribers of other tenants",
     "information disclosure|broken access control"),
    ("admin api", "Delete endpoints have no audit trail",
     "repudiation"),
    ("cache layer", "Poisoned cache entries serve malware to all users",
     "tampering"),
    ("ssh service", "Agent forwarding exposes keys to a compromised jump host",
     "spoofing|information disclosure"),
    ("data warehouse", "Row-level security is off for the finance role",
     "information disclosure|broken access control"),
    ("build worker", "Build secrets are printed to public job logs",
     "information disclosure"),
    ("password reset", "Security questions allow trivially guessable answers",
     "spoofing"),
    ("cdn", "Origin IP is leaked, letting attackers bypass DDoS protection",
     "denial of service"),
    ("container runtime", "A privileged pod mounts the host filesystem",
     "elevation of privilege|container escape"),
    ("oauth flow", "Redirect uri validation accepts open redirects",
     "spoofing|token theft"),
    ("time service", "Clock skew lets attackers replay expired tokens",
     "spoofing|replay"),
    ("reporting api", "Pagination parameters allow dumping the entire dataset",
     "information disclosure"),
    ("print server", "Jobs are spooled world-readable with salary data",
     "information disclosure"),
    ("kms", "Key rotation never happens; the same key serves a decade",
     "information disclosure"),
    ("erp", "A hidden endpoint executes arbitrary SQL from a query param",
     "information disclosure|injection"),
    ("iot hub", "Devices accept firmware images without signature checks",
     "tampering|supply chain"),
    ("load balancer", "Health-check endpoints leak internal topology",
     "information disclosure"),
    ("hr portal", "An attacker changes their own salary record",
     "tampering|broken access control"),
    ("dns", "Zone transfers are allowed to any requester",
     "information disclosure"),
    ("message broker", "Unauthenticated queues expose command channels",
     "spoofing|broken access control"),
    ("backup vault", "Backup deletion requires no second approval",
     "repudiation|tampering"),
    ("code repo", "Branch protection was silently disabled on main",
     "tampering"),
    ("license server", "A crack lets clients skip entitlement checks",
     "elevation of privilege|spoofing"),
    ("video portal", "Signed embed urls never expire",
     "information disclosure"),
    ("scim connector", "Deprovisioning events are dropped silently",
     "elevation of privilege|spoofing"),
    ("nfs share", "Root squashing is disabled on a user-facing export",
     "elevation of privilege"),
    ("graph api", "A query depth bomb exhausts the resolver",
     "denial of service"),
    ("ticketing system", "Attachments are accessible by sequential id",
     "information disclosure|idor|broken access control"),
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
    # ---- v0.3 pool extension (40 more) ----
    ("EDR flags lsass memory access by a signed vendor tool",
     "verify|false positive check|authorized activity check"),
    ("S3 public-access alert fires on a data bucket",
     "containment|restrict access|revoke public"),
    ("A vendor discloses a zero-day in the VPN appliance in the wild",
     "eradication|patch|mitigation|workaround"),
    ("Redis exposes port 6379 to the internet per external scan",
     "containment|firewall|restrict access"),
    ("Certificate for the main domain expires in 48 hours",
     "renewal|patch|remediation|ticket"),
    ("SIEM shows beaconing to a known C2 domain from one laptop",
     "containment|isolate"),
    ("User reports USB drive found in the parking lot plugged in",
     "containment|isolate|forensics"),
    ("Authentication logs show tickets granted with 10-year lifetime",
     "containment|credential reset|kerberos check"),
    ("WAF log shows successful response to a log4j payload string",
     "containment|isolate|investigate"),
    ("An entire /24 of new IPs starts scanning all public ports",
     "monitor|block|rate limit"),
    ("Cloudtrail shows root account usage at 3am local time",
     "containment|credential reset|investigate"),
    ("Antivirus quarantined a cryptominer on a build server",
     "eradication|reimage|credential check"),
    ("DNS logs show a spike in long TXT queries to one domain",
     "investigate|containment"),
    ("Firewall config shows a rule allowing any-any from a partner IP",
     "remediation|restrict access|patch"),
    ("An intern's account downloaded 40k customer records",
     "containment|disable account|escalation|legal"),
    ("Mail logs show auto-forward of an executive's mailbox to gmail",
     "containment|disable rule|credential reset"),
    ("Threat feed lists our CFO's password in a new breach dump",
     "credential reset|containment"),
    ("Two employees report the same MFA push spam at 2am",
     "containment|credential reset|mfa fatigue check"),
    ("Endpoint shows a rogue DHCP server on the guest vlan",
     "containment|isolate|disable port"),
    ("Nightly jobs wrote 500GB of anomalies to the SIEM, drowning alerts",
     "tuning|monitor|false positive check"),
    ("A supply-chain advisory hits the logging library we ship",
     "eradication|patch|inventory|assess impact"),
    ("Pen-test window starts in 30 minutes; scope changed by email",
     "verify authorization|rules of engagement|confirm scope"),
    ("Someone plugged a rogue wireless AP into a conference room port",
     "containment|disable port|physical security"),
    ("Web app logs show mass assignment attempts on the admin field",
     "investigate|patch"),
    ("Log sources from one region stopped shipping entirely",
     "investigate|restore logging|ticket"),
    ("An attacker registered a lookalike domain of our brand",
     "takedown|escalation|legal|monitor"),
    ("Scan finds exposed .git directory on a production web server",
     "containment|remove|rotate credentials"),
    ("Elasticsearch cluster reachable without auth from the internet",
     "containment|restrict access|firewall"),
    ("Firmware update signature validation fails on 200 IoT devices",
     "investigate|halt rollout|verify"),
    ("SIEM shows NTLM relay attempts between two domain controllers",
     "containment|investigate|segment"),
    ("A red-team report reveals persistent access missed for 90 days",
     "eradication|root cause|full sweep"),
    ("Customer support received a vishing call requesting a password reset",
     "verify identity|deny|escalation"),
    ("An S3 bucket policy change was made by an unexpected role",
     "investigate|rollback|containment"),
    ("Print spooler service crashes loop on all workstations",
     "patch|remediation|ticket"),
    ("Threat hunting finds an old webshell on a decommissioned server",
     "eradication|remove|forensics"),
    ("MFA enrollment for 5 executives reset by a helpdesk request",
     "containment|credential reset|investigate"),
    ("Data loss prevention flags a departing engineer's repo clone",
     "escalation|legal|access review"),
    ("Quarterly access review finds 300 stale privileged accounts",
     "remediation|disable account|access review"),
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
