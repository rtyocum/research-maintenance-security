"""
Multi-source CVE scraper → unified CSV
Sources: curl (curl.se) + OpenSSL (openssl-library.org)

Output columns:
  Source, Issue ID, Type (CVE/Bug), Latency (Days),
  LoC Changed, Module, Core Dev (Y/N),
  + extra context columns

Usage:
    pip install requests beautifulsoup4
    export GITHUB_TOKEN=ghp_yourtoken   # optional, raises GH rate limit to 5000/hr
    python cve_scraper.py
"""

import csv
import os
import re
import urllib.parse
from datetime import datetime, timezone
from typing import Optional

import requests
from bs4 import BeautifulSoup

# ── config ────────────────────────────────────────────────────────────────────

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
OUTPUT_CSV = "cve_data.csv"

# curl: only scrape CVEs published on this date
CURL_SECURITY_URL = "https://curl.se/docs/security.html"

NGINX_ADVISORIES_URL = "https://nginx.org/en/security_advisories.html"

# OpenSSL: scrape the main vulnerabilities page (all years)
OPENSSL_VULN_URL = "https://openssl-library.org/news/vulnerabilities/"

# ── known core developers ─────────────────────────────────────────────────────

CURL_CORE_DEVS = {
    "daniel stenberg",
    "stefan eissing",
    "jay satiro",
    "viktor szakats",
    "patrick monnerat",
    "marc hörsken",
    "kamil dudka",
}

OPENSSL_CORE_DEVS = {
    "matt caswell",
    "richard levitte",
    "paul dale",
    "tomas mraz",
    "tomáš mráz",
    "neil horman",
    "viktor dukhovni",
    "ben kaduk",
    "dmitry belyavsky",
    "shane lontis",
    "hugo landau",
    "kurt roeckx",
    "bob beck",
    "nikola pajkovsky",
    "alexandr nedvedicky",
    "igor ustinov",
    "norbert pócs",
}

# ── shared helpers ────────────────────────────────────────────────────────────


def get_soup(url: str) -> BeautifulSoup:
    r = requests.get(url, timeout=15)
    r.raise_for_status()
    return BeautifulSoup(r.text, "html.parser")


def github_get(url: str) -> Optional[dict]:
    """GET a GitHub API endpoint, with optional auth token."""
    headers = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    r = requests.get(url, headers=headers, timeout=15)
    if r.status_code == 403:
        print("    ⚠  GitHub rate limit — set GITHUB_TOKEN for 5000 req/hr")
        return None
    if r.status_code in (404, 422):
        return None
    r.raise_for_status()
    return r.json()


def get_commit_info(github_commit_url: str) -> dict:
    """
    Fetch a single commit from the GitHub API.
    Returns { date, files: [{filename, status, additions, deletions}], loc }
    Works for both github.com and github.openssl.org (extended releases).
    """
    # Normalise github.openssl.org → api.github.com
    url = github_commit_url
    m = re.match(r"https://github\.com/([^/]+)/([^/]+)/commit/([a-f0-9]+)", url)
    if not m:
        # Try openssl extended-releases mirror
        m = re.match(
            r"https://github\.openssl\.org/([^/]+)/([^/]+)/commit/([a-f0-9]+)", url
        )
        if not m:
            return {}
        # Mirror is a GitHub org — use the standard API
        owner, repo, sha = m.group(1), m.group(2), m.group(3)
    else:
        owner, repo, sha = m.group(1), m.group(2), m.group(3)

    api_url = f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}"
    data = github_get(api_url)
    if not data:
        return {}

    date_str = data.get("commit", {}).get("committer", {}).get("date") or data.get(
        "commit", {}
    ).get("author", {}).get("date")
    commit_date = None
    if date_str:
        commit_date = datetime.fromisoformat(date_str.replace("Z", "+00:00"))

    files = [
        {
            "filename": f.get("filename", ""),
            "status": f.get("status", ""),
            "additions": f.get("additions", 0),
            "deletions": f.get("deletions", 0),
        }
        for f in data.get("files", [])
    ]
    loc = sum(f["additions"] + f["deletions"] for f in files)
    return {"date": commit_date, "files": files, "loc": loc}


def infer_module(files: list) -> str:
    """
    Derive a module label from changed file paths.
    Finds the deepest directory prefix shared by the majority of source files.
    e.g. [lib/http.c, lib/http_digest.c]  →  lib/http
         [ssl/statem/statem.c, ssl/statem/statem_lib.c]  →  ssl/statem
    """
    src_exts = {".c", ".h", ".cpp", ".s", ".pl", ".pm"}
    src_files = [
        f["filename"] for f in files if os.path.splitext(f["filename"])[1] in src_exts
    ] or [f["filename"] for f in files]

    if not src_files:
        return "unknown"

    dir_counts: dict[str, int] = {}
    for path in src_files:
        parts = path.split("/")
        for depth in range(1, len(parts)):
            prefix = "/".join(parts[:depth])
            dir_counts[prefix] = dir_counts.get(prefix, 0) + 1

    if not dir_counts:
        return os.path.dirname(src_files[0]) or src_files[0]

    majority = max(1, len(src_files) // 2)
    candidates = [(p, c, p.count("/")) for p, c in dir_counts.items() if c >= majority]
    if candidates:
        candidates.sort(key=lambda x: (x[2], x[1]), reverse=True)
        return candidates[0][0]

    return max(dir_counts, key=lambda k: (dir_counts[k], k.count("/")))


def parse_date_str(raw: str) -> Optional[datetime]:
    """
    Parse a human date string into a datetime.
    Handles: "April 29 2026", "7 April 2026", "April 16th 2026", "29 Apr 2026"
    """
    raw = re.sub(r"(\d+)(st|nd|rd|th)", r"\1", raw).replace(",", "").strip()
    for fmt in (
        "%B %d %Y",
        "%d %B %Y",
        "%b %d %Y",
        "%d %b %Y",
        "%B %d, %Y",
        "%d %B, %Y",
    ):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def enrich_commits(commit_urls: list) -> dict:
    """
    Call GitHub API for each commit URL, aggregate:
    total LoC, all files, earliest commit date, inferred module.
    """
    all_files: list = []
    total_loc = 0
    dates: list = []

    for url in commit_urls:
        print(f"      ↳ GitHub API: {url}")
        info = get_commit_info(url)
        if info:
            all_files.extend(info.get("files", []))
            total_loc += info.get("loc", 0)
            if info.get("date"):
                dates.append(info["date"])

    return {
        "all_files": all_files,
        "total_loc": total_loc,
        "commit_date": min(dates) if dates else None,
        "module": infer_module(all_files) if all_files else "unknown",
    }


# ── curl scraper ──────────────────────────────────────────────────────────────


def scrape_curl() -> list[dict]:
    """
    Scrape curl.se/docs/security.html for CVEs published,
    then fetch each detail page for metadata + GitHub commit links.
    """
    print(f"\n[curl] Fetching security listing...")
    soup = get_soup(CURL_SECURITY_URL)
    rows = soup.select("table tr")[1:]
    severity_map = {"L": "Low", "M": "Medium", "H": "High", "C": "Critical"}

    stubs = []
    for row in rows:
        cols = row.find_all("td")
        if len(cols) < 6:
            continue
        link = cols[4].find("a")
        if not link:
            continue
        cve_m = re.search(r"CVE-[\d-]+", link["href"])
        stubs.append(
            {
                "cve": cve_m.group() if cve_m else "?",
                "title": link.get_text(strip=True),
                "severity": severity_map.get(cols[1].get_text(strip=True), "?"),
                "detail_url": "https://curl.se/docs/" + link["href"],
            }
        )
    print(f"       Found {len(stubs)} CVEs")

    results = []
    for stub in stubs:
        print(f"  → {stub['cve']}")
        detail = _scrape_curl_detail(stub)
        results.append(detail)

    return results


def _scrape_curl_detail(stub: dict) -> dict:
    soup = get_soup(stub["detail_url"])
    text = soup.get_text()

    # GitHub commits (introduced-in first, then fixed-in)
    gh_links = list(
        dict.fromkeys(
            re.findall(r"https://github\.com/curl/curl/commit/[a-f0-9]+", str(soup))
        )
    )
    fixed_in = gh_links[1:] if len(gh_links) > 1 else []

    # HackerOne report ID
    h1_m = re.search(r"hackerone\.com/reports/(\d+)", str(soup))
    h1_id = h1_m.group(1) if h1_m else None

    # Reported date (from timeline prose)
    rep_m = re.search(
        r"reported to the curl project on\s+([A-Za-z]+ \d+(?:st|nd|rd|th)?,? \d{4})",
        text,
        re.IGNORECASE,
    )
    reported_date = parse_date_str(rep_m.group(1)) if rep_m else None

    # Closure date = release sentence in advisory
    rel_m = re.search(
        r"(?:curl|libcurl)\s+[\d.]+\s+was released on\s+"
        r"([A-Za-z]+ \d+(?:st|nd|rd|th)?,? \d{4})",
        text,
        re.IGNORECASE,
    )
    closure_date = parse_date_str(rel_m.group(1)) if rel_m else None

    # Patcher → core dev
    patch_m = re.search(r"Patched-by:\s*(.+)", text)
    patcher = patch_m.group(1).strip() if patch_m else ""
    is_core_dev = patcher.lower() in CURL_CORE_DEVS

    # Affected versions
    aff_m = re.search(r"Affected versions:\s*(.+?)(?:\n|Not affected)", text)
    affected = aff_m.group(1).strip() if aff_m else "N/A"

    # GitHub enrichment
    print(f"       {len(fixed_in)} fix commit(s)")
    gh = enrich_commits(fixed_in)

    # Latency: reported → closure (fallback to commit date)
    final_closure = closure_date or gh["commit_date"]
    latency = None
    if reported_date and final_closure:
        latency = (final_closure - reported_date).days

    return {
        # identity
        "repo": "curl",
        "source": "H1" if h1_id else "GH",
        "issue_id": h1_id or stub["cve"],
        "cve": stub["cve"],
        "type": "CVE",
        "severity": stub["severity"],
        "title": stub["title"],
        # dates
        "reported_date": reported_date,
        "closure_date": final_closure,
        "latency": latency,
        # code
        "loc": gh["total_loc"],
        "module": gh["module"],
        # attribution
        "patcher": patcher,
        "is_core_dev": is_core_dev,
        # extras
        "affected": affected,
        "advisory_url": stub["detail_url"],
        "tracker_url": f"https://hackerone.com/reports/{h1_id}" if h1_id else "",
    }


def extract_and_normalize_commits(html: str) -> list[str]:
    # Get all GitHub commit links
    gh_commits = re.findall(
        r"https://github(?:\.openssl)?\.(?:com|org)/[^\s\"'>]+/commit/[a-f0-9]+", html
    )
    # Get all legacy git.openssl.org links
    gitweb_commits = re.findall(
        r"https://git\.openssl\.org/gitweb/\?p=openssl\.git;a=commitdiff;h=([a-f0-9]{40})",
        html,
    )
    # Convert legacy to GitHub form
    gitweb_as_gh = [
        f"https://github.com/openssl/openssl/commit/{sha}" for sha in gitweb_commits
    ]

    # Merge, remove duplicates
    all_commits = list(dict.fromkeys(gh_commits + gitweb_as_gh))
    return all_commits


def get_cve_reported_date(cve_id: str) -> Optional[datetime]:
    """Fetch CVE reserved date from the MITRE AWG API for the given CVE ID."""
    url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
    try:
        resp = requests.get(url, timeout=10)
        resp.raise_for_status()
        js = resp.json()
        raw = js.get("cveMetadata", {}).get("dateReserved", "")
        if raw:
            # Example: 2026-02-27T13:45:02.161Z
            return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except Exception as e:
        print(f"    Couldn't get reserved date for {cve_id}: {e}")
    return None


def get_cve_published_date(cve_id) -> Optional[datetime]:
    # Use cveawg.mitre.org for best results, see your earlier usage!
    # https://cveawg.mitre.org/api/cve/CVE-2026-3494
    url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
    try:
        resp = requests.get(url, timeout=10)
        resp.raise_for_status()
        js = resp.json()
        raw = js.get("cveMetadata", {}).get("datePublished", "")
        if raw:
            return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except Exception as e:
        print(f"    Couldn't get published date for {cve_id}: {e}")
    return None


# ── OpenSSL scraper ───────────────────────────────────────────────────────────


def scrape_openssl() -> list[dict]:
    """
    Scrape openssl-library.org/news/vulnerabilities/ — one big page with all CVEs.
    Each CVE block has: severity, published date, title, found-by, fix-by,
    affected versions, and per-version git commit links.
    """
    print(f"\n[OpenSSL] Fetching vulnerability page...")
    soup = get_soup(OPENSSL_VULN_URL)

    # Each CVE is an <h3> anchor like <h3 id="CVE-2026-28386">
    cve_headers = soup.find_all("h3")
    print(f"          Found {len(cve_headers)} CVE blocks")

    results = []
    for h3 in cve_headers:
        cve_id = h3.get("id", "")
        if not re.match(r"CVE-", cve_id):
            continue

        result = _parse_openssl_cve_block(h3, cve_id)
        if result:
            results.append(result)

    return results


def _parse_openssl_cve_block(h3, cve_id: str) -> Optional[dict]:
    """
    Parse one CVE block from the OpenSSL page.
    The block starts at the <h3> and runs until the next <h3>.
    Structure is a definition-list style with bold labels.
    """
    print(f"  → Parsing {cve_id}...")
    # Collect sibling elements until next h3

    siblings = []
    for sib in h3.parent.find_next_siblings():
        if sib.name == "h3":
            break
        siblings.append(sib)

    block_soup = BeautifulSoup("".join(str(s) for s in siblings), "html.parser")
    block_text = block_soup.get_text(separator="\n")

    def extract_field(label: str) -> str:
        """Find the text after a bold label in the block."""
        tag = block_soup.find(
            lambda t: t.name in ("strong", "b", "dt")
            and label.lower() in t.get_text().lower()
        )
        if not tag:
            return ""
        # Text is usually in the next sibling <dd> or the parent's next sibling
        nxt = tag.find_next_sibling()
        if nxt:
            return nxt.get_text(strip=True)
        parent_nxt = tag.parent.find_next_sibling() if tag.parent else None
        if parent_nxt:
            return parent_nxt.get_text(strip=True)
        return ""

    severity = extract_field("Severity") or extract_field("severity")
    published = extract_field("Published at") or extract_field("published")
    title = extract_field("Title") or extract_field("title")
    found_by = extract_field("Found by") or extract_field("found by")
    fix_dev = extract_field("Fix developed by") or extract_field("fix developed")

    # Fallback: regex from raw text
    if not severity:
        m = re.search(r"Severity\s*\n\s*(\w+)", block_text)
        severity = m.group(1) if m else "?"
    if not published:
        m = re.search(r"Published at\s*\n\s*(.+)", block_text)
        published = m.group(1).strip() if m else ""
    if not title:
        m = re.search(r"Title\s*\n\s*(.+)", block_text)
        title = m.group(1).strip() if m else h3.get_text(strip=True)
    if not found_by:
        m = re.search(r"Found by\s*\n\s*(.+)", block_text)
        found_by = m.group(1).strip() if m else ""
    if not fix_dev:
        m = re.search(r"Fix developed by\s*\n\s*(.+)", block_text)
        fix_dev = m.group(1).strip() if m else ""

    # Parse closure date
    closure_date = parse_date_str(published) if published else None

    # All git commit links in the block (one per affected version branch)
    all_commits = extract_and_normalize_commits(str(block_soup))

    # Use only the latest-branch commit (first listed = newest version)
    # for LoC — avoids multiplying the same fix across N branches
    primary_commits = all_commits[:1]

    # Affected versions
    affected_items = block_soup.find_all("li")
    affected = "; ".join(li.get_text(strip=True) for li in affected_items) or "N/A"

    # Advisory .txt URL
    advisory_link = block_soup.find("a", href=re.compile(r"secadv/\d+\.txt"))
    advisory_url = advisory_link["href"] if advisory_link else ""

    # Core dev check — any of the fixers match?
    fix_dev_lower = fix_dev.lower()
    is_core_dev = any(dev in fix_dev_lower for dev in OPENSSL_CORE_DEVS)

    # Determine source
    # OpenSSL uses: OSS-Fuzz, internal researchers, external firms — no H1
    source = "GH"  # all OpenSSL bugs come through GitHub / direct report
    if "oss-fuzz" in found_by.lower():
        source = "OSS-Fuzz"

    print(f"  → {cve_id}  ({len(all_commits)} commits)")

    # GitHub enrichment — only primary branch commit to avoid duplicate LoC
    gh = enrich_commits(primary_commits)

    reported_date = get_cve_reported_date(cve_id)

    return {
        "repo": "openssl",
        "source": source,
        "issue_id": cve_id,
        "cve": cve_id,
        "type": "CVE",
        "severity": severity,
        "title": title,
        # dates — OpenSSL only publishes closure date, no reported date
        "reported_date": reported_date,
        "closure_date": closure_date,
        "latency": (
            (closure_date - reported_date).days
            if reported_date and closure_date
            else None
        ),
        # code
        "loc": gh["total_loc"],
        "module": gh["module"],
        # attribution
        "patcher": fix_dev,
        "is_core_dev": is_core_dev,
        # extras
        "affected": affected,
        "advisory_url": advisory_url,
        "tracker_url": f"https://www.cve.org/CVERecord?id={cve_id}",
        "found_by": found_by,
    }


def scrape_nginx() -> list[dict]:
    print(f"\n[nginx] Fetching security advisories...")
    url = "https://nginx.org/en/security_advisories.html"
    soup = get_soup(url)
    advisories = soup.select("ul > li > p")
    rows = []
    for p in advisories:
        html = str(p)
        # --- Description/title: first text before <br>
        title = (
            (p.contents[0]).strip()
            if p.contents and isinstance(p.contents[0], str)
            else p.get_text("", strip=True)
        )

        # --- Severity: look for "Severity: ..."
        sev_m = re.search(r"Severity:\s*<b?>?([^<\n]+)", html, re.IGNORECASE)
        severity = sev_m.group(1).strip() if sev_m else ""

        # --- Module: try first bold or fallback to heuristic from title
        mod_tag = p.find("b")
        module = (
            mod_tag.get_text(strip=True)
            if mod_tag
            else title.split("in ", 1)[-1].split()[0] if "in " in title else ""
        )

        # --- Advisory link: look for first "Advisory" link
        adv_a = None
        for a in p.find_all("a", href=True):
            if a.get_text(strip=True).lower().startswith("advisory"):
                adv_a = a["href"]
                break
        advisory_url = adv_a or url

        # --- CVE: look for standard CVE URL or plain CVE-ID in HTML
        cve_m = re.search(r"CVE-\d{4}-\d+", html)
        cve = cve_m.group(0) if cve_m else ""
        # If a CVE link exists, prefer the href for accuracy
        cve_href = None
        for a in p.find_all("a", href=True):
            if "cve.org/CVERecord?id=CVE-" in a["href"]:
                cve_href = a["href"]
        tracker_url = (
            cve_href
            if cve_href
            else (f"https://www.cve.org/CVERecord?id={cve}" if cve else "")
        )

        # --- Not/vulnerable versions:
        text = p.get_text(" ", strip=True)
        nvul = ""
        vul = ""
        m_nvul = re.search(r"Not vulnerable:\s*([^<\n]+)", text)
        if m_nvul:
            nvul = m_nvul.group(1).strip()
        m_vul = re.search(r"Vulnerable:\s*([^<\n]+)", text)
        if m_vul:
            vul = m_vul.group(1).strip()
        affected = f"Not vulnerable: {nvul}; Vulnerable: {vul}".strip("; ")

        # --- Reported date: Ask MITRE via your helper:
        reported_date = get_cve_reported_date(cve)
        # --- Closure date: The page to find these is a SPA.. BeutifulSoup can't extract them, for manual extraction
        closure_date = None  #
        # However, sometimes it's present in the advisory email/thread (can be extracted if you wish)

        # --- Build row
        rows.append(
            {
                "repo": "nginx",
                "source": "NGINX",
                "issue_id": cve,
                "cve": cve,
                "type": "CVE",
                "severity": severity,
                "title": title,
                "reported_date": reported_date,
                "closure_date": closure_date,
                "latency": (
                    (closure_date - reported_date).days
                    if reported_date and closure_date
                    else ""
                ),
                "loc": "",
                "module": module,
                "patcher": "",
                "is_core_dev": "Y",  # N/A but all nginx fixes are by core devs, so mark as Y
                "affected": affected,
                "advisory_url": advisory_url,
                "tracker_url": tracker_url,
                "found_by": "",
            }
        )
    print(f"  {len(rows)} advisories harvested from nginx.org.")
    return rows


def scrape_redis_security_advisories() -> list[dict]:
    print("\n[redis] Fetching GitHub Security Advisories...")

    headers = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"

    # Paginate if there are a lot (default 30 per page)
    advisories = []
    page = 1
    while True:
        url = f"https://api.github.com/repos/redis/redis/security-advisories?per_page=100&page={page}"
        r = requests.get(url, headers=headers)
        if r.status_code != 200:
            print(f"  Failed to fetch page {page}: {r.status_code}")
            break
        chunk = r.json()
        if not chunk:
            break
        advisories.extend(chunk)
        if len(chunk) < 100:
            break
        page += 1

    print(f"  {len(advisories)} advisories found")

    results = []
    for adv in advisories:
        # Primary CVE (may be empty)
        cve = adv.get("cve_id", "")
        closure_date = datetime.fromisoformat(
            adv["published_at"].replace("Z", "+00:00")
        )
        reported_date = None
        # Try to get reserved date from MITRE if there's a CVE
        if cve:
            reported_date = get_cve_reported_date(cve)
        # Otherwise, fallback to GitHub created date
        if not reported_date and adv.get("created_at"):
            reported_date = datetime.fromisoformat(
                adv["created_at"].replace("Z", "+00:00")
            )
        # Latency
        latency = (
            (closure_date - reported_date).days
            if closure_date and reported_date
            else ""
        )

        # Try to extract affected versions (if you want)
        affected = ""
        m3 = re.search(r"Affected versions:?([^\n]+)", adv.get("description", ""))
        if m3:
            affected = m3.group(1).strip()
        # Advisories can have references, extract commit links if present
        gh_commit_links = []
        desc = adv.get("description", "")
        gh_commit_links += re.findall(
            r"https://github.com/redis/redis/commit/[a-f0-9]+", desc
        )
        # You could use them for LoC like OpenSSL, if you wish
        # gh = enrich_commits(gh_commit_links[:1]) if gh_commit_links else {"total_loc": "", "module": "unknown"}
        # For now, leave blank

        results.append(
            {
                "repo": "redis",
                "source": "GHSA",
                "issue_id": cve or adv["ghsa_id"],
                "cve": cve,
                "type": "CVE" if cve else "GHSA",
                "severity": adv.get("severity", ""),
                "title": adv.get("summary", ""),
                "reported_date": reported_date,
                "closure_date": closure_date,
                "latency": latency,
                "loc": "",  # Could be filled by grabbing commit, for now blank
                "module": "unknown",
                "patcher": "",  # Could parse description further
                "is_core_dev": "",
                "affected": affected,
                "advisory_url": adv.get("html_url", ""),  # HTML page for this advisory
                "tracker_url": adv.get("html_url", ""),
                "found_by": "",  # Often given in description
            }
        )

    return results


def scrape_wireshark_advisory_list():
    base = "https://www.wireshark.org/security/"
    soup = get_soup(base)
    records = []
    sec = soup.find("section", id="security-advisories")
    if not sec:
        print("No advisories section found!")
        return []
    for p in sec.find_all("p"):
        a = p.find("a", href=True)
        if not a or not re.match(r"wnpa-sec-\d{4}-\d+", a.get_text(strip=True)):
            continue  # skip intro text etc
        advisory_id = a.get_text(strip=True)
        detail_url = urllib.parse.urljoin(base, a["href"])
        rest = p.get_text(" ", strip=True)
        desc = rest.replace(advisory_id + ".", "").strip()
        m = re.search(r"Fixed in ([\d.,\s]+)", rest)
        fixes = m.group(1).strip() if m else ""
        records.append(
            {
                "advisory_id": advisory_id,
                "detail_url": detail_url,
                "row_description": desc,
                "fix_versions": fixes,
            }
        )

    print(f"  {len(records)} advisories found in Wireshark listing")
    return records


def parse_wireshark_advisory_detail(detail_url):
    soup = get_soup(detail_url)
    section = soup.find("section", class_="release-note")
    if not section:
        print(f"No release-note section found in {detail_url}")
        return {}

    text = section.get_text(separator="\n", strip=True)
    fields = {}

    # Titles
    h2s = section.find_all("h2")
    title = h2s[0].get_text(strip=True) if h2s else ""
    fields["title"] = title

    # <p><strong>Key:</strong> Value</p>
    for p in section.find_all("p"):
        strong = p.find("strong")
        if not strong:
            continue
        label = strong.get_text(strip=True).replace(":", "").lower()
        value = (
            p.get_text(" ", strip=True).replace(strong.get_text(), "").strip(": \n\t")
        )
        fields[label] = value

    # Date
    closure_date = parse_date_str(fields.get("date", "")) if "date" in fields else None
    # Affected/fixed
    affected_versions = fields.get("affected versions", "")
    fixed_versions = fields.get("fixed versions", "")
    # References/CVEs
    cves = []
    for a in section.find_all("a", href=True):
        if "cve" in a["href"].lower():
            m = re.search(r"CVE-\d{4}-\d+", a["href"])
            if m:
                cves.append(m.group(0))
    cve = "; ".join(sorted(set(cves)))
    bug_links = [
        a["href"]
        for a in section.find_all("a", href=True)
        if "bugzilla" in a["href"] or "gitlab.com" in a["href"]
    ]
    # Extended text
    details = {}
    keys = ["Description", "Impact", "Resolution"]
    for h2 in section.find_all(["h2", "h3"]):
        h = h2.get_text(strip=True)
        if h in keys:
            content = ""
            for sib in h2.find_next_siblings():
                if sib.name == "h2" or sib.name == "h3":
                    break
                content += sib.get_text(" ", strip=True) + "\n"
            details[h.lower()] = content.strip()

    return {
        "advisory_id": fields.get("docid", ""),
        "title": fields.get("name", title),
        "closure_date": closure_date,
        "affected_versions": affected_versions,
        "fixed_versions": fixed_versions,
        "cve": cve,
        "bug_links": "; ".join(bug_links),
        "description": details.get("description", ""),
        "impact": details.get("impact", ""),
        "resolution": details.get("resolution", ""),
        "advisory_url": detail_url,
    }


def scrape_wireshark_full():
    base_records = scrape_wireshark_advisory_list()
    rows = []
    for rec in base_records:
        print(f" Fetching details for {rec['advisory_id']}...")
        detail = parse_wireshark_advisory_detail(rec["detail_url"])

        # Try to get reported date from linked bug/issue if GitLab, else None
        reported_date = None
        tracker_url = ""
        gitlab_url = None
        for bl in detail.get("bug_links", "").split(";"):
            bl = bl.strip()
            if "gitlab.com" in bl:
                gitlab_url = bl
                tracker_url = bl
        if gitlab_url:
            m = re.search(r"/issues/(\d+)", gitlab_url)
            if m:
                api_url = (
                    f"https://gitlab.com/api/v4/projects/7898047/issues/{m.group(1)}"
                )
                try:
                    issue = requests.get(api_url, timeout=10).json()
                    if "created_at" in issue:
                        reported_date = datetime.fromisoformat(
                            issue["created_at"].replace("Z", "+00:00")
                        )
                except Exception as e:
                    print(f"    Failed GitLab for {gitlab_url}: {e}")

        if not reported_date:
            # Try to get reported date from CVE if present
            if detail.get("cve"):
                reported_date = get_cve_reported_date(detail["cve"])

        # If no GitLab, set tracker link as bugzilla if present, else advisory
        if not tracker_url and detail.get("bug_links"):
            tracker_url = detail["bug_links"].split(";")[0].strip()
        if not tracker_url:
            tracker_url = rec["detail_url"]

        rows.append(
            {
                "repo": "wireshark",
                "source": "Wireshark",
                "issue_id": detail["cve"] or rec["advisory_id"],
                "cve": detail["cve"],
                "type": "CVE" if detail["cve"] else "Bug",
                "severity": "",  # Can extract more if needed
                "title": detail["title"],
                "reported_date": reported_date,
                "closure_date": detail["closure_date"],
                "latency": (
                    (detail["closure_date"] - reported_date).days
                    if detail["closure_date"] and reported_date
                    else ""
                ),
                "loc": "",
                "module": "",  # could extract more
                "patcher": "",
                "is_core_dev": "",
                "affected": f"Affected: {detail['affected_versions']}; Fixed: {detail['fixed_versions']}".strip(
                    "; "
                ),
                "advisory_url": rec["detail_url"],
                "tracker_url": tracker_url,
                "found_by": "",
            }
        )
    print(f"[wireshark] {len(rows)} advisories collected")
    return rows


def scrape_mbedtls_advisory_links():
    base = "https://mbed-tls.readthedocs.io/en/latest/security-advisories/"
    soup = get_soup(base)
    advisories = []
    ul = soup.find("section", id="security-advisories").find("ul")
    for li in ul.find_all("li", class_="toctree-l1"):
        print(f"  Found advisory link: {li.get_text(strip=True)}")
        a = li.find("a", href=True)
        if not a:
            continue
        title = a.get_text(strip=True)
        href = urllib.parse.urljoin(base, a["href"])
        advisories.append(
            {
                "title": title,
                "detail_url": href,
            }
        )
    return advisories


def parse_mbedtls_advisory(detail_url):
    soup = get_soup(detail_url)
    # parse <table>
    table = soup.find("table")
    fields = {}
    if table:
        for tr in table.find_all("tr"):
            tds = tr.find_all("td")
            if len(tds) != 2:
                continue
            # Label: prefer bolded <strong>, else text
            labeltag = tds[0].find("strong")
            key = (
                labeltag.get_text(strip=True)
                if labeltag
                else tds[0].get_text(strip=True)
            )
            key = key.lower()
            # Value: full text
            val = tds[1].get_text(strip=True)
            fields[key] = val
    print(fields)
    title = fields.get("title", "")
    cve = fields.get("cve", "")
    affected = fields.get("affects", "")
    unaffected = fields.get("not affected", "")
    impact = fields.get("impact", "")
    credits = fields.get("credits", "")
    severity = fields.get("severity", "")
    desc = ""
    for p in soup.find_all("p"):
        s = p.get_text(strip=True)
        if s and cve in s:
            desc = s
            break

    # published date, reported date (parse with robustness!)
    date_raw = fields.get("date", "")
    closure_date = parse_date_str(date_raw) if date_raw else None
    # MITRE "reserved date" for open
    reported_date = get_cve_reported_date(cve) if cve else None
    # Extract fix commits? E.g. for LoC, patcher
    # (extract from <section id="fix-commits"> or "Complete fix")
    patches = []
    fix_sec = soup.find("section", id="fix-commits")
    if fix_sec:
        for code in fix_sec.find_all("code"):
            patch = code.get_text(strip=True)
            if patch and re.match(r"[0-9a-f]{7,}", patch):
                patches.append(patch)
    patcher = credits

    return {
        "title": title,
        "cve": cve,
        "closure_date": closure_date,
        "reported_date": reported_date,
        "severity": severity,
        "affected": affected,
        "unaffected": unaffected,
        "impact": impact,
        "patches": "; ".join(patches),
        "patcher": patcher,
        "advisory_url": detail_url,
        "description": desc,
    }


def scrape_mbedtls_full():
    advisories = scrape_mbedtls_advisory_links()
    rows = []
    for adv in advisories:
        detail = parse_mbedtls_advisory(adv["detail_url"])
        rows.append(
            {
                "repo": "mbedtls",
                "source": "mbedtls.readthedocs.io",
                "issue_id": detail["cve"],
                "cve": detail["cve"],
                "type": "CVE",
                "severity": detail["severity"],
                "title": detail["title"],
                "reported_date": detail["reported_date"],
                "closure_date": detail["closure_date"],
                "latency": (
                    (detail["closure_date"] - detail["reported_date"]).days
                    if detail["closure_date"] and detail["reported_date"]
                    else ""
                ),
                "loc": "",
                "module": "",  # Possible to infer from title/desc
                "patcher": detail.get("patcher", ""),
                "is_core_dev": "",
                "affected": f"Affected: {detail['affected']}; Unaffected: {detail['unaffected']}",
                "advisory_url": detail["advisory_url"],
                "tracker_url": detail["advisory_url"],
                "description": detail["description"],
                "impact": detail["impact"],
                "patches": detail["patches"],
            }
        )
    print(f"[mbedtls] {len(rows)} advisories collected")
    return rows


def scrape_sudo_advisory_list():
    base = "https://www.sudo.ws"
    next_url = "/security/advisories/"
    seen_pages = set()
    records = []
    print("\n[sudo] Fetching advisory list...")

    while next_url and next_url not in seen_pages:
        page_url = urllib.parse.urljoin(base, next_url)
        seen_pages.add(next_url)
        soup = get_soup(page_url)
        for article in soup.select("article.gdoc-post"):
            header = article.find("header", class_="gdoc-post__header")
            if not header:
                continue
            # Title & detail URL
            title_tag = header.find(["h1", "strong", "a"])
            if title_tag.name == "h1" or title_tag.name == "strong":
                title = title_tag.get_text(strip=True)
                a_tag = title_tag.find("a") or header.find("a")
                detail_url = (
                    urllib.parse.urljoin(base, a_tag["href"])
                    if a_tag and a_tag.has_attr("href")
                    else None
                )
            else:
                title = title_tag.get_text(strip=True)
                detail_url = urllib.parse.urljoin(base, title_tag["href"])
            # Closure date
            published = header.find("time")
            closure_date = (
                parse_date_str(published.get_text(strip=True)) if published else None
            )
            records.append(
                {
                    "title": title,
                    "detail_url": detail_url,
                    "closure_date": closure_date,
                }
            )
        # Pagination
        next_a = soup.select_one(
            "ul.pagination li.page-item:not(.disabled) a[aria-label='Next']"
        )
        next_url = next_a["href"] if next_a else None
    print(f"  {len(records)} advisories found")
    return records


def parse_sudo_advisory_detail(detail_url):
    soup = get_soup(detail_url)
    article = soup.find("article", class_="gdoc-post") or soup
    section = article.find("section", class_="gdoc-markdown") or article

    # Title
    h1 = article.find("h1")
    title = h1.get_text(strip=True) if h1 else ""
    # Published date
    pub_time = article.find("time")
    closure_date = parse_date_str(pub_time.get_text(strip=True)) if pub_time else None

    # Description = first <p>
    description = ""
    first_p = section.find("p")
    if first_p:
        description = first_p.get_text(strip=True)

    # Affected versions (after h2 "Sudo versions affected:")
    affected_versions = ""
    affected_h2 = section.find("h2", id="sudo-versions-affected")
    if affected_h2:
        nxt_p = affected_h2.find_next_sibling("p")
        affected_versions = nxt_p.get_text(strip=True) if nxt_p else ""

    # Fixed versions (sometimes after "Fix" section)
    fixed_h2 = section.find("h2", id="fix")
    fixed_versions = ""
    if fixed_h2:
        nxt_p = fixed_h2.find_next_sibling("p")
        if nxt_p:
            # Heuristic: get version numbers
            m = re.search(r"sudo\s+([0-9a-zA-Z.]+)", nxt_p.get_text())
            if m:
                fixed_versions = m.group(1)
            else:
                fixed_versions = nxt_p.get_text(strip=True)

    # CVE(s)
    cves = []
    for a in section.find_all("a", href=True):
        if "CVE-" in a.get_text():
            m = re.search(r"CVE-\d{4}-\d+", a.get_text())
            if m:
                cves.append(m.group(0))
    cve = "; ".join(sorted(set(cves)))

    # Credit
    credit = ""
    credit_h2 = section.find("h2", id="credit")
    if credit_h2:
        nxt_p = credit_h2.find_next_sibling("p")
        credit = nxt_p.get_text(strip=True) if nxt_p else ""

    # References (external advisories)
    references = []
    for a in section.find_all("a", href=True):
        href = a["href"]
        if (
            (href.startswith("http") or href.startswith("//"))
            and not "sudo.ws" in href
            and not "cve.mitre.org" in href
        ):
            references.append(href)

    return {
        "title": title,
        "closure_date": closure_date,
        "affected_versions": affected_versions,
        "fixed_versions": fixed_versions,
        "cve": cve,
        "advisory_url": detail_url,
        "description": description,
        "credit": credit,
        "references": "; ".join(references),
    }


def scrape_sudo_full():
    base_records = scrape_sudo_advisory_list()
    rows = []
    for rec in base_records:
        detail = parse_sudo_advisory_detail(rec["detail_url"])
        # Get MITRE reserved/open date for main CVE (blank if no CVE)
        reported_date = (
            get_cve_reported_date(detail["cve"].split(";")[0])
            if detail["cve"]
            else None
        )

        # Compose unified CSV row
        rows.append(
            {
                "repo": "sudo",
                "source": "sudo.ws",
                "issue_id": detail["cve"] or rec["title"],
                "cve": detail["cve"],
                "type": "CVE" if detail["cve"] else "Bug",
                "severity": "",
                "title": detail["title"],
                "reported_date": reported_date,
                "closure_date": detail["closure_date"],
                "latency": (
                    (detail["closure_date"] - reported_date).days
                    if detail["closure_date"] and reported_date
                    else ""
                ),
                "loc": "",
                "module": "",
                "patcher": detail["credit"],
                "is_core_dev": "",
                "affected": f"Affected: {detail['affected_versions']}; Fixed: {detail['fixed_versions']}".strip(
                    "; "
                ),
                "advisory_url": detail["advisory_url"],
                "tracker_url": detail["advisory_url"],
                "found_by": "",
                "description": detail["description"],
                "references": detail["references"],
            }
        )
    print(f"[sudo] {len(rows)} advisories collected")
    return rows


def extract_postgres_fix_date(ann_url):
    if not ann_url:
        return None
    soup = get_soup(ann_url)
    # Find yyyy-mm-dd in first <table class="table"> under "Fix Published"
    table = soup.find("table", class_="table")
    if not table:
        return None
    for tr in table.find_all("tr"):
        ths = [th.get_text(strip=True) for th in tr.find_all("th")]
        tds = [td.get_text(strip=True) for td in tr.find_all("td")]
        if ths and "Fix Published" in ths[0]:
            date_str = tds[0] if tds else ""
            if date_str:
                return datetime.strptime(date_str, "%Y-%m-%d").replace(
                    tzinfo=timezone.utc
                )
    # Fallback: search for yyyy-mm-dd
    text = soup.get_text()
    m = re.search(r"\b(\d{4}-\d{2}-\d{2})\b", text)
    if m:
        return datetime.strptime(m.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return None


def scrape_postgres_advisory_table():
    base = "https://www.postgresql.org"
    url = base + "/support/security/"
    soup = get_soup(url)
    table = soup.find("table", class_="table-striped")
    rows = []
    for tr in table.find("tbody").find_all("tr"):
        tds = tr.find_all("td")
        # Reference (CVE+Announcement)
        cve_a = tds[0].find("a", href=True, string=re.compile(r"CVE-"))
        cve = cve_a.get_text(strip=True) if cve_a else ""
        cve_url = urllib.parse.urljoin(base, cve_a["href"]) if cve_a else ""
        ann_link = urllib.parse.urljoin(base, cve_a["href"]) if cve_a else ""
        affected = tds[1].get_text(strip=True)
        fixed = tds[2].get_text(strip=True)
        # Component (could have CVSS score and vector)
        component = ""
        cvss = ""
        vector = ""
        comp_td = tds[3]
        if comp_td.contents:
            comp = comp_td.find(text=True, recursive=False)
            component = comp.strip() if comp else ""
            cvss_a = comp_td.find("a", href=True)
            cvss = cvss_a.text.strip() if cvss_a else ""
            cv_vec = comp_td.find("span", class_="cvssvector")
            vector = cv_vec.get_text(strip=True) if cv_vec else ""
        desc = tds[4].get_text(separator=" ", strip=True)
        # More details page (could lead to more info)
        more_details_a = tds[4].find("a", href=True)
        more_details = (
            urllib.parse.urljoin(base, more_details_a["href"]) if more_details_a else ""
        )

        rows.append(
            {
                "cve": cve,
                "cve_url": cve_url,
                "ann_link": ann_link,
                "affected": affected,
                "fixed": fixed,
                "component": component,
                "cvss": cvss,
                "cvss_vector": vector,
                "description": desc,
                "details_url": more_details,
            }
        )
    return rows


def scrape_postgres_full():
    entries = scrape_postgres_advisory_table()
    res = []
    for row in entries:
        closure_date = extract_postgres_fix_date(row["ann_link"])
        reported_date = get_cve_reported_date(row["cve"]) if row["cve"] else None
        res.append(
            {
                "repo": "postgresql",
                "source": "postgresql.org",
                "issue_id": row["cve"],
                "cve": row["cve"],
                "type": "CVE",
                "severity": row["cvss"],
                "title": row["description"],
                "reported_date": reported_date,
                "closure_date": closure_date,
                "latency": (
                    (closure_date - reported_date).days
                    if (reported_date and closure_date)
                    else ""
                ),
                "loc": "",
                "module": row["component"],
                "patcher": "",
                "is_core_dev": "",
                "affected": f"Affected: {row['affected']}; Fixed: {row['fixed']}",
                "advisory_url": row["details_url"] or row["cve_url"],
                "tracker_url": row["details_url"] or row["cve_url"],
                "cvss_vector": row["cvss_vector"],
            }
        )
    print(f"[postgresql] {len(res)} advisories collected")
    return res


def scrape_xen_advisories():
    base = "https://xenbits.xenproject.org/xsa/"
    page = base + "index.html"
    soup = get_soup(page)
    table = soup.find("table")
    if not table:
        return []
    rows = []
    counter = 0
    trs = table.find_all("tr")
    for tr in trs[1:]:  # skip header
        print(f"Processing row {counter+1}/{len(trs)-1}", end="\r")
        counter += 1
        tds = tr.find_all("td")
        if len(tds) < 6:
            continue
        # Advisory ID and URL
        adv_a = tds[0].find("a", href=True)
        advisory_id = adv_a.get_text(strip=True)
        advisory_url = urllib.parse.urljoin(base, adv_a["href"])
        # Public Release & Updated Dates
        closure_str = tds[1].get_text(strip=True)
        closure_date = None
        try:
            closure_date = datetime.strptime(
                closure_str.split()[0], "%Y-%m-%d"
            ).replace(tzinfo=timezone.utc)
        except Exception:
            pass
        # Updated date (could use for "last modified" if you wish)
        updated = tds[2].get_text(strip=True)
        # Version (left as-is, not always relevant)
        # CVEs (may be multiple <a>s)
        cves = []
        for a in tds[4].find_all("a", href=True):
            m = re.search(r"CVE-\d{4}-\d+", a.get_text())
            if m:
                cves.append(m.group(0))
        # Title
        title = tds[5].get_text(strip=True)

        # Per-CVE output, or join as multiple?
        cve_field = "; ".join(sorted(cves)) if cves else ""

        # Reported date: Use MITRE for main CVE if present
        reported_date = get_cve_reported_date(cves[0]) if cves else None

        rows.append(
            {
                "repo": "xen",
                "source": "xenproject.org",
                "issue_id": cve_field or advisory_id,
                "cve": cve_field,
                "type": "CVE" if cves else "Bug",
                "title": title,
                "reported_date": reported_date,
                "closure_date": closure_date,
                "latency": (
                    (closure_date - reported_date).days
                    if closure_date and reported_date
                    else ""
                ),
                "loc": "",
                "module": "",  # You can parse heuristically from title if you want
                "patcher": "",
                "is_core_dev": "",
                "affected": "",
                "advisory_url": advisory_url,
                "tracker_url": advisory_url,
            }
        )
    print(f"[xen] {len(rows)} advisories collected")
    return rows


def scrape_apache24():
    url = "https://httpd.apache.org/security/vulnerabilities_24.html"
    soup = get_soup(url)
    all_dl = soup.find_all("dl")
    if not all_dl:
        print("No <dl> found in page")
        return []
    rows = []
    for dl in all_dl:
        dts = dl.find_all("dt")
        for dt in dts:
            h3 = dt.find("h3", id=True)
            if not h3:
                continue
            cve_id = h3["id"]
            # Severity: moderate/important/etc at start of h3
            sev_m = re.match(r"(\w+):", h3.text.strip())
            severity = sev_m.group(1).capitalize() if sev_m else ""
            # Title: inner <name>
            name_tag = h3.find("name")
            title = name_tag.text.strip() if name_tag else h3.get_text(strip=True)
            # Tracker URL (CVE link)
            cve_a = h3.find("a", href=True, string=re.compile("CVE-"))
            tracker_url = cve_a["href"] if cve_a else ""
            # Detail dd
            dd = dt.find_next_sibling("dd")
            description = ""
            affected = ""
            patched = ""
            reported_date = None
            closure_date = None
            patcher = ""
            if dd:
                # Find description/affected in <p>
                all_ps = dd.find_all("p")
                for p in all_ps:
                    txt = p.get_text(" ", strip=True)
                    if (
                        not description
                        and txt
                        and not txt.startswith("Acknowledgements")
                    ):
                        description = txt
                    if "affect" in txt.lower() or "fixed" in txt.lower():
                        affected += txt + " "
                # Find finder/credit(s)
                for li in dd.find_all("li"):
                    if (
                        li.text.lower().startswith("finder:")
                        or "credit" in li.text.lower()
                    ):
                        if patcher:
                            patcher += "; "
                        patcher += (
                            li.get_text(strip=True)
                            .replace("finder:", "")
                            .replace("credit:", "")
                            .strip()
                        )
                # Table with fields
                table = dd.find("table")
                if table:
                    for tr in table.find_all("tr"):
                        tds = tr.find_all("td", class_="cve-header")
                        vls = tr.find_all("td", class_="cve-value")
                        if not tds or not vls:
                            continue
                        label = tds[0].get_text(strip=True).lower()
                        value = vls[0].get_text(strip=True)
                        if "report" in label:
                            try:
                                reported_date = datetime.strptime(value, "%Y-%m-%d")
                            except Exception:
                                pass
                        elif "update" in label:
                            try:
                                closure_date = datetime.strptime(value, "%Y-%m-%d")
                            except Exception:
                                pass
                        elif "affect" in label:
                            affected += value + " "
                affected = affected.strip()
            # Compose row -- use parse_date_str for robustness if you want
            rows.append(
                {
                    "repo": "httpd",
                    "source": "httpd.apache.org",
                    "issue_id": cve_id,
                    "cve": cve_id,
                    "type": "CVE",
                    "severity": severity,
                    "title": title,
                    "reported_date": reported_date,
                    "closure_date": closure_date,
                    "latency": (
                        (closure_date - reported_date).days
                        if closure_date and reported_date
                        else ""
                    ),
                    "loc": "",
                    "module": "",
                    "patcher": patcher,
                    "is_core_dev": "",
                    "affected": affected,
                    "advisory_url": url + "#" + cve_id,
                    "tracker_url": tracker_url,
                    "description": description,
                }
            )
    print(f"[apache24] {len(rows)} advisories collected")
    return rows


def extract_cve_link(cell):
    for a in cell.find_all("a", href=True):
        # Get the text, but extract only the CVE-* as a regex from it
        m = re.search(r"(CVE-\d{4}-\d{4,7})", a.get_text())
        if m:
            print(f"Found CVE link: {a['href']} with text '{m.group()}'")
            return a, m.group()
        print(
            f"Skipping non-CVE link: {a['href']} with text '{a.get_text(strip=True)}'"
        )
    return None, ""


def scrape_mariadb_cve_table():
    url = "https://mariadb.com/docs/server/security/cve/community-server/"
    soup = get_soup(url)
    # Each row is a div with class 'group/row', each cell = div[role=cell]
    records = []
    for row in soup.find_all("div", class_="group/row"):
        cells = row.find_all("div", role="cell")
        if len(cells) < 3:
            continue
        # CVE and CVE link
        cells = row.find_all("div", role="cell")
        cve_a, cve = extract_cve_link(cells[0])
        cve_url = cve_a["href"] if cve_a else ""

        # CVSS
        cvss = cells[1].text.strip()
        # Fixed version
        fixed_a = cells[2].find("a", href=True)
        fixed_version = (
            fixed_a.get_text(strip=True) if fixed_a else cells[2].text.strip()
        )
        fixed_url = urllib.parse.urljoin(url, fixed_a["href"]) if fixed_a else ""
        # Published date from CVE API
        closure_date = get_cve_published_date(cve) if cve else None

        # Reserved date (open/reported date) from MITRE as well for latency
        reported_date = get_cve_reported_date(cve) if cve else None
        records.append(
            {
                "repo": "mariadb",
                "source": "mariadb.com",
                "issue_id": cve,
                "cve": cve,
                "type": "CVE",
                "severity": cvss,
                "title": "",
                "reported_date": reported_date,
                "closure_date": closure_date,
                "latency": (
                    (closure_date - reported_date).days
                    if closure_date and reported_date
                    else ""
                ),
                "loc": "",
                "module": "",
                "patcher": "",
                "is_core_dev": "",
                "affected": "",
                "advisory_url": fixed_url,
                "tracker_url": cve_url,
                "fixed_version": fixed_version,
            }
        )
    print(f"[mariadb] {len(records)} CVEs collected")
    return records


# ── CSV output ────────────────────────────────────────────────────────────────

FIELDNAMES = [
    # ── primary columns ──
    "Source",
    "Issue ID",
    "Type (CVE/Bug)",
    "Latency (Days)",
    "LoC Changed",
    "Module",
    "Core Dev (Y/N)",
    # ── context columns ──
    "Repo",
    "CVE",
    "Severity",
    "Title",
    "Patcher",
    "Reported Date",
    "Closure Date",
    "Affected Versions",
    "Advisory URL",
    "Tracker URL",
]


def build_row(r: dict) -> dict:
    return {
        "Source": r.get("source", ""),
        "Issue ID": r.get("issue_id", ""),
        "Type (CVE/Bug)": r.get("type", "CVE"),
        "Latency (Days)": r.get("latency", ""),
        "LoC Changed": r.get("loc", ""),
        "Module": r.get("module", "unknown"),
        "Core Dev (Y/N)": "Y" if r.get("is_core_dev") else "N",
        "Repo": r.get("repo", ""),
        "CVE": r.get("cve", ""),
        "Severity": r.get("severity", ""),
        "Title": r.get("title", ""),
        "Patcher": r.get("patcher", ""),
        "Reported Date": (
            r["reported_date"].strftime("%Y-%m-%d") if r.get("reported_date") else ""
        ),
        "Closure Date": (
            r["closure_date"].strftime("%Y-%m-%d") if r.get("closure_date") else ""
        ),
        "Affected Versions": r.get("affected", ""),
        "Advisory URL": r.get("advisory_url", ""),
        "Tracker URL": r.get("tracker_url", ""),
    }


def print_preview(rows: list):
    widths = [10, 14, 14, 15, 12, 22, 14]
    keys = [
        "Source",
        "Issue ID",
        "Type (CVE/Bug)",
        "Latency (Days)",
        "LoC Changed",
        "Module",
        "Core Dev (Y/N)",
    ]
    sep = "─" * (sum(widths) + 2 * len(widths))
    print(f"\n{sep}")
    print("  ".join(k.ljust(widths[i]) for i, k in enumerate(keys)))
    print(sep)
    for row in rows:
        vals = [str(row[k]) for k in keys]
        print("  ".join(v.ljust(widths[i]) for i, v in enumerate(vals)))
    print(sep)


def write_csv(rows: list, path: str):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
    print(f"\n✔  Saved → {path}  ({len(rows)} rows)")


# ── main ──────────────────────────────────────────────────────────────────────


def main():
    if GITHUB_TOKEN:
        print("✔  GITHUB_TOKEN set — authenticated GitHub API (5000 req/hr)")
    else:
        print("⚠  No GITHUB_TOKEN — unauthenticated (60 req/hr)")
        print("   Set with:  export GITHUB_TOKEN=ghp_yourtoken\n")

    all_records: list[dict] = []

    # ── curl ──
    curl_records = scrape_curl()
    all_records.extend(curl_records)
    print(f"\n[curl] {len(curl_records)} records collected")

    # ── OpenSSL ──
    openssl_records = scrape_openssl()
    all_records.extend(openssl_records)
    print(f"\n[OpenSSL] {len(openssl_records)} records collected")

    # ── Nginx ──
    nginx_records = scrape_nginx()
    all_records.extend(nginx_records)
    print(f"[nginx] {len(nginx_records)} records collected.\n")

    # ── Redis ──
    redis_records = scrape_redis_security_advisories()
    all_records.extend(redis_records)
    print(f"\n[redis] {len(redis_records)} advisories collected.")

    # ── Wireshark ──
    wireshark_records = scrape_wireshark_full()
    all_records.extend(wireshark_records)

    # ── mbedtls ──
    mbedtls_records = scrape_mbedtls_full()
    all_records.extend(mbedtls_records)

    # ── Sudo ──
    sudo_records = scrape_sudo_full()
    all_records.extend(sudo_records)

    # ── Apache 2.4 ──
    apache_records = scrape_apache24()
    all_records.extend(apache_records)

    # ── MariaDB ──
    mariadb_records = scrape_mariadb_cve_table()
    all_records.extend(mariadb_records)

    # ── output ──
    rows = [build_row(r) for r in all_records]
    print_preview(rows)
    write_csv(rows, OUTPUT_CSV)

    # Stats
    by_repo: dict[str, int] = {}
    for r in all_records:
        by_repo[r["repo"]] = by_repo.get(r["repo"], 0) + 1
    print("\n  Records by source:")
    for repo, count in sorted(by_repo.items()):
        print(f"    {repo:15} {count}")
    print(f"    {'TOTAL':15} {len(all_records)}")

    no_loc = [r for r in rows if r["LoC Changed"] == ""]
    if no_loc:
        print(f"\n⚠  {len(no_loc)} rows missing LoC (GitHub rate limit or no commit)")
        print("   Set GITHUB_TOKEN and re-run to fill these in.")


if __name__ == "__main__":
    main()
