#!/usr/bin/env python3
"""
Phishing Mail Detector CLI – OSINT-oriented analysis
Features:
- .eml, stdin, or text file input
- Headers parsing: From, Reply-To, Return-Path, Message-ID, DKIM-Signature, Received chain
- Domain OSINT: DNS A/MX, SPF/DMARC TXT, punycode/homoglyph
- URL analysis: punycode, IP literals, shorteners, suspicious TLDs
- Content heuristics: urgency, credential, payment
- Attachments heuristics
- DKIM parsing (domain, selector, algo, signature presence)
- Received-chain sanity checks (hop count, private IPs, chronological order)
- Scoring and verdict
- JSON output mode for pipelines


"""

import argparse
import email
import email.policy
import re
import sys
import textwrap
import json
from email.utils import parseaddr, parsedate_to_datetime
from urllib.parse import urlparse

# Other dependencies if this is not installed,
try:
    import dns.resolver  # pip install dnspython
except Exception:
    print("Warning: 'dnspython' package is not installed so install this via, pip install dnspython", file=sys.stderr)
    dns = None

try:
    import idna  # pip install idna
except Exception:
    print("Warning: 'idna' package is not installed so install this via, pip install idna", file=sys.stderr)
    idna = None


# Constants and heuristics


SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "work", "click", "link", "country", "gq", "tk", "ml",
    "men", "cf", "ga", "win", "bet"
}
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "adf.ly"
}
EXECUTABLE_EXTS = {".exe", ".scr", ".bat", ".cmd", ".ps1", ".apk", ".jar", ".com"}
SCRIPT_EXTS = {".js", ".vbs", ".msi", ".wsf"}
MACRO_DOC_EXTS = {".docm", ".xlsm", ".pptm"}
ARCHIVE_EXTS = {".zip", ".rar", ".7z"}
OFFICE_EXTS = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"}

# phishing mails will contain these such of patterns,
URGENCY_PATTERNS = [
    r"urgent", r"immediate action", r"verify now", r"account suspended",
    r"password expires", r"limited time", r"final notice"
]
CREDENTIAL_PATTERNS = [
    r"enter your password", r"login here", r"re-authenticate", r"confirm credentials",
    r"verify your account", r"update your payment"
]
PAYMENT_PATTERNS = [
    r"wire transfer", r"bank details", r"invoice attached", r"payment overdue",
    r"gift card", r"bitcoin", r"crypto"
]
# Email format regex: ^ means start anchor, [A-Za-z0-9._%+\-']+ means local part & Allows letters, digits, ., _, %, +, -, ' (one or more) as same others are used for domain name and TLD part andlast $ means End anchor.
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-']+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")

# Private IP regex format,
PRIVATE_IP_RE = re.compile(
    r"(^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$)|(^172\.(1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}$)|(^192\.168\.\d{1,3}\.\d{1,3}$)"
)


# Utility helpers

def safe_lower(s: str) -> str:
    return (s or "").lower()

def extract_urls_from_text(text: str):
    url_pattern = re.compile(r"https?://[^\s<>\)\"\']+")
    return url_pattern.findall(text or "")

def get_domain_from_email(addr: str) -> str:
    if not addr:
        return ""
    _, email_addr = parseaddr(addr)
    if not email_addr:
        return ""
    parts = email_addr.split("@")
    if len(parts) != 2:
        return ""
    return parts[1].strip().lower()

#Punycode reperesent some unicode charaters using ASCII and Phishers use punycode to create homoglyph attacks.
def is_punycode(domain: str) -> bool:
    if not domain:
        return False
    return domain.startswith("xn--") or any(lbl.startswith("xn--") for lbl in domain.split("."))

def decode_punycode(domain: str) -> str:
    if not idna or not domain:
        return domain
    try:
        return idna.decode(domain)
    except Exception:
        return domain

def has_homoglyphs(domain: str) -> bool:
    try:
        domain.encode("ascii")
        return is_punycode(domain)
    except Exception:
        return True

# This function extracts the top-level domain (TLD)
def domain_tld(domain: str) -> str:
    try:
        return domain.rsplit(".", 1)[1].lower()
    except Exception:
        return ""

def is_ip_literal(host: str) -> bool:
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))

def check_dns_records(domain: str):
    results = {
        "has_A": False,
        "has_MX": False,
        "spf": None,
        "dmarc": None,
        "dns_ok": False,
        "errors": []
    }
    if not dns:
        results["errors"].append("dnspython not installed; skipping DNS checks.")
        return results
    try:
        try:
            dns.resolver.resolve(domain, "A")
            results["has_A"] = True
        except Exception:
            pass
        try:
            dns.resolver.resolve(domain, "AAAA")
            results["has_A"] = results["has_A"] or True
        except Exception:
            pass
        try:
            dns.resolver.resolve(domain, "MX")
            results["has_MX"] = True
        except Exception:
            pass
        try:
            txt = dns.resolver.resolve(domain, "TXT")
            for r in txt:
                s = b"".join(r.strings).decode("utf-8", errors="ignore")
                if s.lower().startswith("v=spf1"):
                    results["spf"] = s
                    break
        except Exception:
            pass
        try:
            dmarc_domain = f"_dmarc.{domain}"
            txt = dns.resolver.resolve(dmarc_domain, "TXT")
            for r in txt:
                s = b"".join(r.strings).decode("utf-8", errors="ignore")
                if s.lower().startswith("v=dmarc1"):
                    results["dmarc"] = s
                    break
        except Exception:
            pass
        results["dns_ok"] = results["has_A"]
    except Exception as e:
        results["errors"].append(f"DNS error: {e}")
    return results

def parse_email_obj(raw: str):
    try:
        return email.message_from_string(raw, policy=email.policy.default)
    except Exception:
        return None

def read_text_file(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()

def parse_headers(msg):
    headers = {}
    for h in ["From", "To", "Reply-To", "Return-Path", "Subject", "Date",
              "Message-ID", "DKIM-Signature"]:
        headers[h] = msg.get(h)
    # Collect all Received headers in order from top to bottom
    headers["Received"] = msg.get_all("Received", [])
    return headers

def get_body_text(msg):
    if msg.is_multipart():
        parts = []
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain":
                try:
                    parts.append(part.get_content())
                except Exception:
                    continue
            elif ct == "text/html":
                try:
                    parts.append(part.get_content())
                except Exception:
                    continue
        return "\n\n".join(parts)
    else:
        try:
            return msg.get_content()
        except Exception:
            return ""

def extract_attachments(msg):
    files = []
    for part in msg.walk():
        fn = part.get_filename()
        if fn:
            files.append(fn)
    return files

def ext_of(fn: str) -> str:
    fn = fn or ""
    m = re.search(r"\.([A-Za-z0-9]+)$", fn)
    return ("." + m.group(1).lower()) if m else ""


# DKIM parsing (heuristic)


DKIM_TAG_RE = re.compile(r"([a-z])=([^;]+)")

def parse_dkim(dkim_header: str):
    """
    Parse DKIM-Signature header into a dict of tags.
    Example fields: v, a, d, s, h, bh, b, t, c
    This does not verify cryptography; it just parses and validates presence.
    """
    info = {
        "present": False,
        "tags": {},
        "notes": []
    }
    if not dkim_header:
        info["notes"].append("No DKIM-Signature header present.")
        return info

    info["present"] = True
    try:
        # normalize: remove folding whitespace/newlines
        normalized = " ".join(dkim_header.split())
        # extract tags
        for m in DKIM_TAG_RE.finditer(normalized):
            tag = m.group(1)
            val = m.group(2).strip()
            info["tags"][tag] = val

        # Expectations
        for required in ["d", "s", "a", "b", "bh", "h"]:
            if required not in info["tags"]:
                info["notes"].append(f"DKIM missing tag: {required}")

        # Basic sanity: domain d= must be a plausible domain
        d_dom = info["tags"].get("d", "")
        if d_dom and not re.search(r"\.[A-Za-z]{2,}$", d_dom):
            info["notes"].append(f"DKIM d= domain suspicious: {d_dom}")

        # Selector format
        s_sel = info["tags"].get("s", "")
        if s_sel and not re.match(r"^[A-Za-z0-9._\-]+$", s_sel):
            info["notes"].append(f"DKIM s= selector suspicious: {s_sel}")

    except Exception as e:
        info["notes"].append(f"DKIM parse error: {e}")

    return info


# Received-chain checks


def parse_received_header(h: str):
    """
    Attempt to extract from host, by host, and date.
    This is heuristic; Received headers vary widely.
    """
    info = {"raw": h, "from": None, "by": None, "ip": None, "date": None, "notes": []}
    try:
        # Extract from/by hosts
        m_from = re.search(r"from\s+([^\s\(\);]+)", h, flags=re.IGNORECASE)
        m_by = re.search(r"\sby\s+([^\s\(\);]+)", h, flags=re.IGNORECASE)
        if m_from:
            info["from"] = m_from.group(1)
        if m_by:
            info["by"] = m_by.group(1)

        # Extract IP in brackets
        m_ip = re.search(r"\[([0-9]{1,3}(?:\.[0-9]{1,3}){3})\]", h)
        if m_ip:
            info["ip"] = m_ip.group(1)

        # Extract date at end
        m_date = re.search(r";\s*(.*)$", h)
        if m_date:
            date_str = m_date.group(1).strip()
            try:
                info["date"] = parsedate_to_datetime(date_str)
            except Exception:
                info["notes"].append(f"Could not parse Received date: {date_str}")

        # Private IP?
        if info["ip"] and PRIVATE_IP_RE.match(info["ip"]):
            info["notes"].append(f"Private IP hop: {info['ip']}")
    except Exception as e:
        info["notes"].append(f"Received parse error: {e}")
    return info

def analyze_received_chain(received_headers):
    hops = [parse_received_header(h) for h in (received_headers or [])]
    issues = []
    chronological_ok = True
    for i in range(1, len(hops)):
        prev = hops[i-1]
        cur = hops[i]
        if prev.get("date") and cur.get("date"):
            if prev["date"] < cur["date"]:
                # Top-down order typically shows later hops first; allow variations.
                pass
            else:
                # If dates don't increase in expected order, flag it (heuristic).
                chronological_ok = False
                issues.append("Received dates out of expected order.")
                break
    hop_count = len(hops)
    if hop_count == 0:
        issues.append("No Received headers found (suspicious).")
    elif hop_count > 12:
        issues.append(f"Unusually many hops: {hop_count}")

    # Collect private IP notes
    for h in hops:
        for n in h.get("notes", []):
            if "Private IP hop" in n:
                issues.append(n)

    return {
        "hop_count": hop_count,
        "chronological_ok": chronological_ok,
        "issues": list(set(issues)),  # deduplicate
        "hops": hops
    }


# Scoring and analysis


def score_email(headers, body_text, urls, attachments, dkim_info, received_info):
    score = 0
    reasons = []

    # From / Reply-To domain mismatch
    from_addr = headers.get("From") or ""
    reply_to = headers.get("Reply-To") or ""
    return_path = headers.get("Return-Path") or ""

    from_domain = get_domain_from_email(from_addr)
    reply_domain = get_domain_from_email(reply_to)
    ret_domain = get_domain_from_email(return_path)

    if reply_domain and from_domain and reply_domain != from_domain:
        score += 10
        reasons.append(f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain}).")

    if ret_domain and from_domain and ret_domain != from_domain:
        score += 6
        reasons.append(f"Return-Path domain ({ret_domain}) differs from From domain ({from_domain}).")

    # Basic email format check
    _, parsed_from_email = parseaddr(from_addr)
    if not EMAIL_REGEX.match(parsed_from_email or ""):
        score += 8
        reasons.append("From email format is suspicious or malformed.")

    # Punycode / homoglyph
    if has_homoglyphs(from_domain):
        score += 10
        decoded = decode_punycode(from_domain)
        if decoded != from_domain:
            reasons.append(f"From domain uses punycode/homoglyphs: {from_domain} -> {decoded}.")
        else:
            reasons.append("From domain contains non-ASCII or punycode.")

    # DNS checks
    if from_domain:
        dns_res = check_dns_records(from_domain)
        if not dns_res.get("has_A"):
            score += 12
            reasons.append("From domain lacks A/AAAA DNS records.")
        if not dns_res.get("has_MX"):
            score += 10
            reasons.append("From domain lacks MX records (cannot receive mail).")
        if dns_res.get("spf") is None:
            score += 6
            reasons.append("SPF record not found.")
        if dns_res.get("dmarc") is None:
            score += 6
            reasons.append("DMARC record not found.")
        for err in dns_res.get("errors", []):
            reasons.append(f"DNS check note: {err}")

    # DKIM parsing impact
    if dkim_info.get("present"):
        # Missing critical DKIM tags
        missing = [n for n in dkim_info.get("notes", []) if n.startswith("DKIM missing tag")]
        if missing:
            score += 6
            reasons += missing
        # Suspicious selector/domain
        for n in dkim_info.get("notes", []):
            if "selector suspicious" in n or "domain suspicious" in n:
                score += 4
                reasons.append(n)
    else:
        score += 6
        reasons.append("No DKIM-Signature header present.")

    # Received chain checks
    if not received_info.get("chronological_ok"):
        score += 6
        reasons.append("Received chain dates out of order.")
    hop_count = received_info.get("hop_count", 0)
    if hop_count == 0:
        score += 8
        reasons.append("No Received headers present.")
    elif hop_count > 12:
        score += 4
        reasons.append(f"Excessive hop count: {hop_count}")
    for issue in received_info.get("issues", []):
        if "Private IP hop" in issue:
            score += 4
            reasons.append(issue)

    # URL checks
    for u in urls:
        try:
            p = urlparse(u)
            host = (p.netloc or "").lower()
            tld = domain_tld(host)
            if is_ip_literal(host):
                score += 8
                reasons.append(f"URL uses IP literal: {u}")
            if is_punycode(host):
                score += 8
                reasons.append(f"URL host uses punycode: {host}")
            if tld in SUSPICIOUS_TLDS:
                score += 6
                reasons.append(f"URL TLD '{tld}' is commonly abused: {u}")
            if host in URL_SHORTENERS:
                score += 6
                reasons.append(f"URL shortener used: {host} -> {u}")
        except Exception:
            continue

    # Content heuristics
    lower_body = safe_lower(body_text)
    for pat in URGENCY_PATTERNS:
        if re.search(pat, lower_body):
            score += 4
            reasons.append(f"Urgency phrase detected: '{pat}'")
    for pat in CREDENTIAL_PATTERNS:
        if re.search(pat, lower_body):
            score += 6
            reasons.append(f"Credential request detected: '{pat}'")
    for pat in PAYMENT_PATTERNS:
        if re.search(pat, lower_body):
            score += 6
            reasons.append(f"Payment/wire phrase detected: '{pat}'")

    # Attachment heuristics
    for fn in attachments:
        ext = ext_of(fn)
        if ext in EXECUTABLE_EXTS:
            score += 12
            reasons.append(f"Executable attachment: {fn}")
        elif ext in SCRIPT_EXTS:
            score += 10
            reasons.append(f"Script attachment: {fn}")
        elif ext in MACRO_DOC_EXTS:
            score += 10
            reasons.append(f"Macro-enabled Office document: {fn}")
        elif ext in ARCHIVE_EXTS:
            score += 6
            reasons.append(f"Archive attachment (may contain malware): {fn}")

    # Subject heuristics
    subject = headers.get("Subject") or ""
    if re.search(r"invoice|payment|overdue|urgent|suspended|password", safe_lower(subject)):
        score += 4
        reasons.append("Suspicious subject keywords detected.")

    return score, reasons

def verdict(score: int):
    if score >= 30:
        return "Likely phishing", "high"
    elif score >= 18:
        return "Suspicious", "medium"
    else:
        return "Likely legitimate", "low"


# CLI workflow


def analyze_email_source(raw_email_text: str, output_json: bool = False):
    msg = parse_email_obj(raw_email_text)
    if not msg:
        err = "Error: Unable to parse email content."
        if output_json:
            print(json.dumps({"error": err}, ensure_ascii=False))
        else:
            print(err, file=sys.stderr)
        sys.exit(2)

    headers = parse_headers(msg)
    body_text = get_body_text(msg)
    attachments = extract_attachments(msg)

    # Gather URLs
    urls = []
    urls += extract_urls_from_text(body_text)
    for h in ["List-Unsubscribe", "Sender", "References", "Comments"]:
        urls += extract_urls_from_text(msg.get(h) or "")

    # DKIM
    dkim_info = parse_dkim(headers.get("DKIM-Signature"))

    # Received chain
    received_info = analyze_received_chain(headers.get("Received"))

    # Scoring
    score, reasons = score_email(headers, body_text, urls, attachments, dkim_info, received_info)
    verdict_label, conf = verdict(score)

    report = {
        "verdict": verdict_label,
        "confidence": conf,
        "score": score,
        "headers": {
            "from": headers.get("From"),
            "reply_to": headers.get("Reply-To"),
            "return_path": headers.get("Return-Path"),
            "subject": headers.get("Subject"),
            "date": headers.get("Date"),
            "message_id": headers.get("Message-ID"),
            "dkim_signature": headers.get("DKIM-Signature"),
            "received_count": len(headers.get("Received") or [])
        },
        "dkim": dkim_info,
        "received_chain": received_info,
        "urls_found": urls,
        "attachments": attachments,
        "Reasons": reasons,
        "notes": [
            "DNS/SPF/DMARC checks require dnspython (pip install dnspython).",
            "To run this code it requires idna (pip install idna).",
            "This tool parses DKIM but does not perform cryptographic verification."
        ],
    }

    if output_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
       
       
        print(r"""__________.__    .__       .__            _____         .__.__   
\______   \  |__ |__| _____|  |__        /     \ _____  |__|  |  
 |     ___/  |  \|  |/  ___/  |  \      /  \ /  \\__  \ |  |  |  
 |    |   |   Y  \  |\___ \|   Y  \    /    Y    \/ __ \|  |  |__
 |____|   |___|  /__/____  >___|  /____\____|__  (____  /__|____/
               \/        \/     \/_____/       \/     \/         """)
        
        print("\n=== Pish_Mail: CLI Based Phishing Mail Detector Report  ===\n")
        print(f"Verdict: {verdict_label} (confidence: {conf})")
        print(f"Score: {score}")
        print("\nSummary:")
        print(f"- From: {report['headers']['from']}")
        print(f"- Reply-To: {report['headers']['reply_to']}")
        print(f"- Return-Path: {report['headers']['return_path']}")
        print(f"- Subject: {report['headers']['subject']}")
        print(f"- Date: {report['headers']['date']}")
        print(f"- Message-ID: {report['headers']['message_id']}")
        print(f"- DKIM [DomainKeys Identified Mail] present: {report['dkim']['present']}")
        print(f"- Received hops: {report['headers']['received_count']}")
        print(f"- URLs found: {len(urls)}")
        print(f"- Attachments: {', '.join(attachments) if attachments else 'None'}")

        if report["dkim"]["notes"]:
            print("\nDKIM notes:")
            for n in report["dkim"]["notes"]:
                print(f"- {n}")

        if report["received_chain"]["issues"]:
            print("\nReceived-chain issues:")
            for n in report["received_chain"]["issues"]:
                print(f"- {n}")

        if reasons:
            print("\nReasons:")
            for r in reasons:
                print(f"- {r}")

        print("\nNotes:")
        for n in report["notes"]:
            print(f"- {n}")

def main():
    parser = argparse.ArgumentParser(
        description="Pish_Mail: CLI Based Phishing Mail Detector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
        Example usage:
          - Analyze a .eml file:
              python mail.py --eml suspicious.eml

          - Analyze raw email text (paste):
              python mail.py --stdin

          - Analyze a text file containing email body:
              python mail.py --text body.txt

          - JSON output for pipelines:
              python mail.py --eml suspicious.eml --json
        """),
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--eml", help="Path to .eml email file")
    group.add_argument("--text", help="Path to a text file containing raw email content")
    group.add_argument("--stdin", action="store_true", help="Read raw email from stdin")
    parser.add_argument("--json", action="store_true", help="Output JSON for pipelines")
    args = parser.parse_args()

    if args.eml:
        raw = read_text_file(args.eml)
        analyze_email_source(raw, output_json=args.json)
    elif args.text:
        raw = read_text_file(args.text)
        analyze_email_source(raw, output_json=args.json)
    elif args.stdin:
        if not args.json:
            print("Paste raw email content, then press Ctrl+D (Linux/macOS) or Ctrl+Z + Enter (Windows):")
        raw = sys.stdin.read()
        analyze_email_source(raw, output_json=args.json)

if __name__ == "__main__":
    main()
