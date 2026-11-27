"""
SafeNet AI — 3 Specialized Security Agents + Safe Static URL Analyzer
1. Email Analysis Agent
2. URL Safety Agent (strictly static via urllib.parse — never clicks or fetches untrusted links)
3. Message / SMS Scam Agent
4. Threat Intelligence Knowledge Base Matcher + optional Gemini 2.0 Flash enrichment
"""

import os
import re
from typing import Dict, List
from urllib.parse import urlparse

THREAT_KB = [
    {
        "id": "KB-01",
        "title": "Banking KYC / Account Suspension Phishing",
        "keywords": ["kyc", "suspended", "pan", "otp", "sbi", "yono", "pin"],
        "advice": "Banks never ask for OTP, PIN, or KYC updates via external links. Use only the official banking app.",
    },
    {
        "id": "KB-02",
        "title": "Business Email Compromise (CEO Wire Fraud)",
        "keywords": ["wire transfer", "confidential", "board meeting", "do not call", "urgent", "invoice"],
        "advice": "Verify any urgent payment request via a known phone number out-of-band before transferring funds.",
    },
    {
        "id": "KB-03",
        "title": "Fake Courier / Delivery Fee Smishing",
        "keywords": ["parcel", "warehouse", "redelivery", "customs", "indiapost", "package"],
        "advice": "Official courier services never collect redelivery fees over raw IP links or URL shorteners.",
    },
    {
        "id": "KB-04",
        "title": "Lookalike Domain / Suspicious TLD Spoofing",
        "keywords": [".xyz", ".top", ".tk", ".ml", "bit.ly", "tinyurl"],
        "advice": "Inspect the root domain carefully—attackers register cheap lookalike domains to impersonate brands.",
    },
    {
        "id": "KB-05",
        "title": "Credential Harvesting Login Trap",
        "keywords": ["login", "verify", "password", "account", "confirm"],
        "advice": "Never enter credentials on unencrypted HTTP pages or links received in unsolicited messages.",
    },
]


def email_analysis_agent(sender: str, body: str) -> Dict:
    flags: List[str] = []
    score = 0
    s, b = (sender or "").lower(), (body or "").lower()
    if not s and not b:
        return {"agent": "Email Analysis Agent", "score": 0, "flags": ["No email content supplied."]}

    if "@" in s:
        domain = s.split("@", 1)[1]
        if re.search(r"\.(xyz|top|tk|ml|gq|click|info)$", domain):
            score += 35
            flags.append(f"High-risk sender domain TLD detected ({domain}).")
        if re.search(r"(sbi|hdfc|icici|paypal|amazon|apple|microsoft)", domain) and not re.search(
            r"(sbi\.co\.in|hdfcbank\.com|icicibank\.com|paypal\.com|amazon\.in)$", domain
        ):
            score += 35
            flags.append(f"Possible brand impersonation / lookalike domain ({domain}).")
        if any(tok in domain for tok in ("-portal", "-update", "-verify")):
            score += 20
            flags.append(f"Suspicious hyphenated verification domain ({domain}).")

    if re.search(r"wire transfer|confidential|do not call|gift card", b):
        score += 35
        flags.append("Business Email Compromise (BEC) secrecy & payment urgency detected.")
    if re.search(r"password|otp|pin|debit card|cvv|\bpan\b", b):
        score += 30
        flags.append("Requests sensitive credentials (OTP, PIN, PAN, or card details).")
    if not flags:
        flags.append("No obvious email spoofing or credential-harvesting patterns detected.")

    return {"agent": "Email Analysis Agent", "score": min(100, score), "flags": flags}


def url_safety_agent(raw_url: str) -> Dict:
    """Strictly static URL analysis — NEVER makes outbound network requests to untrusted URLs."""
    flags: List[str] = []
    score = 0
    u_str = (raw_url or "").strip()
    if not u_str:
        return {"agent": "URL Safety Agent", "score": 0, "flags": ["No URL provided for static inspection."]}

    parsed = urlparse(u_str if u_str.startswith(("http://", "https://")) else f"http://{u_str}")
    host = (parsed.hostname or "").lower()
    if not host:
        return {"agent": "URL Safety Agent", "score": 65, "flags": ["Malformed or obfuscated URL structure."]}

    if parsed.scheme == "http":
        score += 25
        flags.append("Uses unencrypted HTTP instead of HTTPS.")
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        score += 45
        flags.append(f"Uses raw IP address host ({host}) instead of a registered domain.")
    if re.search(r"\.(xyz|top|tk|ml|gq|pw|cc|buzz)$", host):
        score += 35
        flags.append(f"Suspicious low-reputation TLD on host ({host}).")
    if re.search(r"(bit\.ly|tinyurl\.com|t\.co|rb\.gy|shorturl)", host):
        score += 30
        flags.append(f"URL shortener hides true destination ({host}).")
    if "xn--" in host:
        score += 40
        flags.append("Punycode / homoglyph internationalized domain attack indicator.")
    if "@" in u_str:
        score += 35
        flags.append("Contains '@' redirect trick to mask true destination.")
    if re.search(r"(login|verify|kyc|otp|update-pan|pay-customs|password)", (parsed.path + "?" + parsed.query).lower()):
        score += 25
        flags.append("URL path targets sensitive login, KYC, or payment action.")
    if not flags:
        flags.append(f"Static inspection clean for {host} (HTTPS, standard domain).")

    return {"agent": "URL Safety Agent", "score": min(100, score), "flags": flags}


def message_scam_agent(body: str) -> Dict:
    flags: List[str] = []
    score = 0
    b = (body or "").lower()
    if not b:
        return {"agent": "Message / SMS Agent", "score": 0, "flags": ["No message body provided."]}

    if re.search(r"urgent|immediately|within \d+ hours|suspended|permanent block|final warning", b):
        score += 35
        flags.append("High-pressure urgency & fear tactics (account block / countdown).")
    if re.search(r"kyc|otp|upi|pin|\bpan\b|bank account", b):
        score += 30
        flags.append("Financial / KYC / OTP harvesting language detected.")
    if re.search(r"parcel|redelivery|customs|lottery|won ₹|free gift|job offer", b):
        score += 30
        flags.append("Common SMS scam lure (fake courier fee, prize, or job).")
    if re.search(r"click|tap link|verify now|pay ₹", b):
        score += 15
        flags.append("Direct call-to-action pushing immediate link click or payment.")
    if not flags:
        flags.append("Neutral transactional tone — no social engineering cues detected.")

    return {"agent": "Message / SMS Agent", "score": min(100, score), "flags": flags}



import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import quote
from urllib.request import Request, urlopen


def _fetch_json_safe(url: str, timeout: float = 3.0):
    try:
        req = Request(url, headers={"Accept": "application/json", "User-Agent": "SafeNet-AI/1.0"})
        with urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))
    except Exception:
        return None


def _root_domain(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    if ".".join(parts[-2:]) in {"co.in", "co.uk", "com.au", "org.in", "gov.in", "ac.in"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def live_online_domain_intel(host: str) -> Dict:
    """Runs parallel Google DNS-over-HTTPS (A/MX/SPF/DMARC) + RDAP domain-age lookup."""
    if not host or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        return {"online": False, "note": "No domain or raw IP host"}
    root = _root_domain(host)
    urls = {
        "a": f"https://dns.google/resolve?name={quote(host)}&type=A",
        "mx": f"https://dns.google/resolve?name={quote(root)}&type=MX",
        "txt": f"https://dns.google/resolve?name={quote(root)}&type=TXT",
        "dmarc": f"https://dns.google/resolve?name=_dmarc.{quote(root)}&type=TXT",
        "rdap": f"https://rdap.org/domain/{quote(root)}",
    }
    with ThreadPoolExecutor(max_workers=5) as pool:
        futs = {k: pool.submit(_fetch_json_safe, u) for k, u in urls.items()}
        res = {k: f.result() for k, f in futs.items()}

    if not res["a"] and not res["rdap"]:
        return {"online": False, "note": "Live DNS/RDAP unreachable; static analysis used"}

    ips = [x["data"] for x in (res["a"] or {}).get("Answer", []) if x.get("type") == 1]
    mx_count = len((res["mx"] or {}).get("Answer", []))
    txts = [str(x.get("data", "")) for x in (res["txt"] or {}).get("Answer", [])]
    has_spf = any("v=spf1" in t.lower() for t in txts)
    has_dmarc = any("v=dmarc1" in str(x.get("data", "")).lower() for x in (res["dmarc"] or {}).get("Answer", []))

    age_days = None
    reg_date = None
    for ev in (res["rdap"] or {}).get("events", []):
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            reg_date = ev["eventDate"][:10]
            try:
                dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                age_days = max(0, (datetime.now(timezone.utc) - dt).days)
            except Exception:
                pass
            break

    flags = []
    bonus = 0
    if (res["a"] or {}).get("Status") == 3:
        bonus += 15
        flags.append(f"Live DNS: Domain '{host}' does not resolve (NXDOMAIN).")
    if not has_spf and not has_dmarc and res["a"]:
        bonus += 10
        flags.append(f"Live DNS: Missing SPF & DMARC records on {root}.")
    if age_days is not None and age_days < 45:
        bonus += 25
        flags.append(f"Live RDAP: Newly registered domain ({age_days} days old).")

    return {
        "online": True,
        "root_domain": root,
        "ips": ips[:3],
        "mx_records": mx_count,
        "has_spf": has_spf,
        "has_dmarc": has_dmarc,
        "registered_date": reg_date,
        "age_days": age_days,
        "risk_bonus": bonus,
        "flags": flags,
    }


def run_combined_threat_analysis(sender: str = "", url: str = "", message: str = "") -> Dict:
    e_res = email_analysis_agent(sender, message)
    u_res = url_safety_agent(url)
    m_res = message_scam_agent(message)

    active = [r["score"] for r in (e_res, u_res, m_res) if r["score"] > 0]
    combined = (
        min(100, round(max(active) * 0.65 + (sum(active) / len(active)) * 0.45))
        if active
        else 5
    )
    verdict = "CRITICAL PHISHING" if combined >= 70 else ("SUSPICIOUS" if combined >= 40 else "LIKELY SAFE")

    hay = f"{sender} {url} {message}".lower()
    kb_matches = [k for k in THREAT_KB if any(w in hay for w in k["keywords"])]

    safety_steps = (
        [
            "Do NOT click any link, download attachments, or share OTP/PIN/payment details.",
            "Verify the request independently via the official app or published helpline.",
            "Review and approve the queued Quarantine / Block action in the Human Approval tab.",
        ]
        if combined >= 40
        else ["No major threat indicators found. Always confirm unexpected payment requests directly in official apps."]
    )

    ai_summary = None
    if os.getenv("GOOGLE_API_KEY"):
        try:
            from langchain_google_genai import ChatGoogleGenerativeAI
            llm = ChatGoogleGenerativeAI(model="gemini-2.0-flash", temperature=0.2)
            prompt = (
                f"Summarize these 3 security agent findings in 2 plain-English sentences for a non-technical user. "
                f"Combined risk: {combined}/100 ({verdict}). "
                f"Email flags: {e_res['flags']}. URL flags: {u_res['flags']}. Message flags: {m_res['flags']}."
            )
            ai_summary = llm.invoke(prompt).content
        except Exception:
            ai_summary = None

    host_for_live = ""
    if url.strip():
        p_u = urlparse(url.strip() if url.strip().startswith(("http://", "https://")) else f"http://{url.strip()}")
        host_for_live = (p_u.hostname or "").lower()
    elif "@" in sender:
        host_for_live = sender.strip().split("@", 1)[1].lower()
    live_intel = live_online_domain_intel(host_for_live) if host_for_live else {"online": False}
    if live_intel.get("online"):
        combined = min(100, combined + live_intel.get("risk_bonus", 0))
        u_res["flags"].extend(live_intel.get("flags", []))
        verdict = "CRITICAL PHISHING" if combined >= 70 else ("SUSPICIOUS" if combined >= 40 else "LIKELY SAFE")

    return {
        "combined_score": combined,
        "live_online_intel": live_intel,
        "verdict": verdict,
        "ai_summary": ai_summary,
        "email_agent": e_res,
        "url_agent": u_res,
        "message_agent": m_res,
        "kb_matches": kb_matches,
        "safety_recommendations": safety_steps,
        "requires_hitl_action": combined >= 40,
    }
