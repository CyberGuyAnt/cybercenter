"""CyberCenter daily builder.

Pulls public security feeds (CISA KEV + news RSS), tiers every item, adds
plain-English explanations, and writes site/data.json plus site/index.html.
Standard library only, so GitHub Actions needs no installs.
"""
import json
import re
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

UA = {"User-Agent": "CyberGuyAnt-CyberCenter/2.0 (+https://github.com/CyberGuyAnt)"}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FEEDS = [
    ("CISA", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed_full.xml"),
]
PER_FEED = 8
KEV_COUNT = 12
ATOM = "{http://www.w3.org/2005/Atom}"

# ---- Tier system ---------------------------------------------------------
# BREAKING: attackers are hitting this right now   -> act today
# HIGH:     serious, confirmed damage or exploits  -> act this week
# WATCH:    vulnerabilities/patches to keep an eye on
# FYI:      industry news, research, context
TIER_RULES = [
    ("BREAKING", ["actively exploited", "zero-day", "0-day", "zero day", "emergency directive",
                  "in the wild", "exploited in attacks", "under attack", "mass exploitation"]),
    ("HIGH", ["ransomware", "breach", "hacked", "data leak", "leaked", "stolen", "backdoor",
              "supply chain", "critical vulnerability", "critical flaw", "exploit", "wiper"]),
    ("WATCH", ["vulnerability", "vulnerabilities", "patch", "update", "flaw", "cve-", "malware",
               "phishing", "botnet", "ddos", "advisory", "bug", "infostealer", "scam"]),
]

# ---- Jargon decoder ------------------------------------------------------
DECODER = {
    "zero-day": "A flaw attackers found before the vendor did, so there was no fix ready on day zero.",
    "ransomware": "Malware that locks or steals a victim's files, then demands payment to get them back.",
    "phishing": "A fake message (email, text, call) designed to trick you into clicking, paying, or sharing a password.",
    "cve": "A Common Vulnerabilities and Exposures ID, like a case number for one specific security flaw.",
    "patch": "A software update that fixes a security flaw. Patching fast is the #1 defense.",
    "botnet": "An army of hacked devices (often cameras and routers) controlled together by one attacker.",
    "ddos": "Distributed denial of service: flooding a website with junk traffic until it falls over.",
    "malware": "Any malicious software: viruses, spyware, ransomware, and more.",
    "backdoor": "A hidden way into a system that skips the normal login.",
    "breach": "A confirmed incident where attackers got into a system and accessed data.",
    "exploit": "Code or a technique that takes advantage of a flaw to break in.",
    "infostealer": "Malware that grabs saved passwords, browser cookies, and crypto wallets.",
    "supply chain": "Attacking a trusted vendor or software update to reach all of that vendor's customers.",
    "apt": "Advanced persistent threat: a well-funded, usually state-backed hacking group.",
    "mfa": "Multi-factor authentication: a second proof of identity, like a code or app prompt.",
    "credential": "Login info: usernames, passwords, tokens.",
    "kev": "CISA's Known Exploited Vulnerabilities list: flaws confirmed to be used by real attackers.",
}


def fetch(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.read()


def parse_date(text):
    if not text:
        return None
    try:
        d = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        try:
            d = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def parse_feed(raw):
    root = ET.fromstring(raw)
    items = []
    for it in root.iter("item"):
        items.append((it.findtext("title", ""), it.findtext("link", ""),
                      parse_date(it.findtext("pubDate"))))
    for it in root.iter(f"{ATOM}entry"):
        link = it.find(f"{ATOM}link")
        items.append((it.findtext(f"{ATOM}title", ""),
                      link.get("href", "") if link is not None else "",
                      parse_date(it.findtext(f"{ATOM}updated") or it.findtext(f"{ATOM}published"))))
    return items[:PER_FEED]


def tier_for(title):
    t = title.lower()
    for tier, words in TIER_RULES:
        if any(w in t for w in words):
            return tier
    return "FYI"


def decoder_terms(title):
    t = title.lower()
    found = []
    for term in DECODER:
        if re.search(r"\b" + re.escape(term), t):
            found.append(term)
    return found


def safe_link(url):
    url = (url or "").strip()
    return url if url.startswith(("https://", "http://")) else ""


def get_news(errors):
    out = []
    for source, url in FEEDS:
        try:
            for title, link, d in parse_feed(fetch(url)):
                title = (title or "").strip()
                if not title:
                    continue
                out.append({
                    "id": "n:" + (safe_link(link) or title),
                    "kind": "news",
                    "tier": tier_for(title),
                    "title": title,
                    "source": source,
                    "link": safe_link(link),
                    "date": d.isoformat() if d else None,
                    "terms": decoder_terms(title),
                })
        except Exception as e:
            errors.append(f"{source}: {e}")
    return out


def get_kev(now, errors):
    try:
        data = json.loads(fetch(KEV_URL))
    except Exception as e:
        errors.append(f"CISA KEV: {e}")
        return []
    vulns = sorted(data["vulnerabilities"], key=lambda v: v["dateAdded"], reverse=True)[:KEV_COUNT]
    out = []
    for v in vulns:
        added = datetime.fromisoformat(v["dateAdded"]).replace(tzinfo=timezone.utc)
        ransomware = v.get("knownRansomwareCampaignUse") == "Known"
        fresh = (now - added).days <= 2
        vendor, product = v["vendorProject"], v["product"]
        if product.lower().startswith(vendor.lower()):
            vendor = ""  # CISA sometimes repeats the vendor inside the product name
        who = f"{vendor} {product}".strip()
        name = v["vulnerabilityName"].strip()
        blurb = (f"Hackers are already exploiting this flaw in {who}. "
                 f"CISA ordered federal agencies to fix it by {v.get('dueDate', 'soon')}.")
        if ransomware:
            blurb += " Ransomware gangs are known to use it."
        out.append({
            "id": "k:" + v["cveID"],
            "kind": "kev",
            "tier": "BREAKING" if (ransomware or fresh) else "HIGH",
            "title": name if name.lower().startswith((product.lower(), who.lower())) else f"{who}: {name}",
            "cve": v["cveID"],
            "vendor": vendor,
            "product": v["product"],
            "source": "CISA KEV",
            "link": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
            "date": added.isoformat(),
            "due": v.get("dueDate"),
            "ransomware": ransomware,
            "blurb": blurb,
            "terms": ["kev", "cve", "patch"],
        })
    return out


def threat_level(items):
    b = sum(i["tier"] == "BREAKING" for i in items)
    h = sum(i["tier"] == "HIGH" for i in items)
    if b >= 4:
        return "SEVERE"
    if b >= 1 or h >= 6:
        return "HIGH"
    if h >= 1:
        return "ELEVATED"
    return "GUARDED"


def main():
    now = datetime.now(timezone.utc)
    errors = []
    seen, items = set(), []
    for i in get_kev(now, errors) + get_news(errors):
        if i["id"] not in seen:
            seen.add(i["id"])
            items.append(i)
    order = {"BREAKING": 0, "HIGH": 1, "WATCH": 2, "FYI": 3}
    items.sort(key=lambda i: (order[i["tier"]], -(datetime.fromisoformat(i["date"]).timestamp()
                                                   if i["date"] else 0)))
    used = sorted({t for i in items for t in i["terms"]})
    data = {
        "updated": now.isoformat(),
        "threat_level": threat_level(items),
        "counts": {t: sum(i["tier"] == t for i in items) for t in order},
        "items": items,
        "decoder": {t: DECODER[t] for t in used},
        "errors": errors,
    }
    out = Path("site")
    out.mkdir(exist_ok=True)
    payload = json.dumps(data, ensure_ascii=False)
    (out / "data.json").write_text(payload, encoding="utf-8")
    template = (Path(__file__).parent / "template.html").read_text(encoding="utf-8")
    html_out = template.replace("__DATA__", payload.replace("</", "<\\/"))
    (out / "index.html").write_text(html_out, encoding="utf-8")
    print(f"Built CyberCenter: {len(items)} items, level {data['threat_level']}, "
          f"{len(errors)} feed errors")


if __name__ == "__main__":
    main()
