import csv
import os

import requests
from bs4 import BeautifulSoup

# ==== API/TOKEN SETUP ====
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")  # Or set directly
GITLAB_TOKEN = os.environ.get("GITLAB_TOKEN")

APACHE_BZ_COOKIE_STRING = "Bugzilla_login=82144; Bugzilla_logincookie=6XKo9Ykcwa; ..."
APACHE_BZ_COOKIES = dict(
    item.split("=", 1) for item in APACHE_BZ_COOKIE_STRING.split("; ") if "=" in item
)


# ========== GitHub ==========
def make_github_headers():
    headers = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return headers


def fetch_github_issues(
    repo, label=None, title_contains=None, min_comments=1, max_issues=60
):
    base_url = f"https://api.github.com/repos/{repo}/issues"
    results, page, fetched = [], 1, 0
    params = {
        "state": "closed",
        "sort": "updated",
        "direction": "desc",
        "per_page": min(100, max_issues),
    }
    headers = make_github_headers()
    while fetched < max_issues:
        params["page"] = page
        resp = requests.get(base_url, params=params, headers=headers)
        resp.raise_for_status()
        issues = resp.json()
        if not issues:
            break
        for issue in issues:
            if "pull_request" in issue:
                continue
            if label:
                labels = [l["name"].lower() for l in issue.get("labels", [])]
                if label.lower() not in labels:
                    continue
            if (
                title_contains
                and title_contains.lower() not in issue.get("title", "").lower()
            ):
                continue
            if issue.get("comments", 0) < min_comments:
                continue
            results.append(
                {
                    "repo": repo.split("/")[1],
                    "opened": issue["created_at"],
                    "resolved": issue["closed_at"],
                    "closed": issue["closed_at"],
                    "url": issue["html_url"],
                    "title": issue["title"],
                }
            )
            fetched += 1
            if fetched >= max_issues:
                break
        if fetched >= max_issues or not issues:
            break
        page += 1
    return results


# ========== GitLab (Wireshark) ==========
def fetch_gitlab_wireshark(min_comments=1, max_issues=60):
    project_id = "wireshark/wireshark".replace("/", "%2F")
    results, seen = [], set()
    headers = {"Accept": "application/json"}
    if GITLAB_TOKEN:
        headers["PRIVATE-TOKEN"] = GITLAB_TOKEN

    def fetch_for_label(label):
        params = {
            "state": "closed",
            "labels": label,
            "per_page": 60,
            "order_by": "updated_at",
            "sort": "desc",
        }
        issues, page, fetched = [], 1, 0
        while fetched < max_issues:
            params["page"] = page
            resp = requests.get(
                f"https://gitlab.com/api/v4/projects/{project_id}/issues",
                headers=headers,
                params=params,
            )
            resp.raise_for_status()
            chunk = resp.json()
            if not chunk:
                break
            for issue in chunk:
                if issue.get("user_notes_count", 0) < min_comments:
                    continue
                issues.append(issue)
                fetched += 1
                if fetched >= max_issues:
                    break
            if fetched >= max_issues or not chunk:
                break
            page += 1
        return issues

    all_issues = fetch_for_label("bug") + fetch_for_label("crash")
    for issue in all_issues:
        iid = issue["id"]
        if iid not in seen:
            results.append(
                {
                    "repo": "wireshark",
                    "opened": issue["created_at"],
                    "resolved": issue.get("closed_at") or "",
                    "closed": issue.get("closed_at") or "",
                    "url": issue["web_url"],
                    "title": issue["title"],
                }
            )
            seen.add(iid)
        if len(results) >= max_issues:
            break
    return results


# ========== Jira (MariaDB) ==========
def fetch_mariadb_jira(min_comments=0, max_issues=60):
    url = "https://jira.mariadb.org/rest/api/2/search"
    jql = "issuetype=Bug AND status=Closed ORDER BY created DESC"
    params = {
        "jql": jql,
        "fields": "summary,created,resolutiondate,key,comment",
        "maxResults": max_issues,
    }
    resp = requests.get(url, params=params)
    resp.raise_for_status()
    data = resp.json()
    results = []
    for issue in data.get("issues", []):
        fields = issue.get("fields", {})
        num_comments = fields.get("comment", {}).get("total", 0)
        if num_comments < min_comments:
            continue
        results.append(
            {
                "repo": "mariadb",
                "opened": fields.get("created", ""),
                "resolved": fields.get("resolutiondate", ""),
                "closed": fields.get("resolutiondate", ""),
                "url": f"https://jira.mariadb.org/browse/{issue.get('key')}",
                "title": fields.get("summary", ""),
            }
        )
    return results


# ========== Apache Bugzilla ==========


def extract_reported(soup_bug):
    for tr in soup_bug.find_all("tr"):
        th = tr.find("th", class_="field_label")
        if th and th.text.strip().startswith("Reported:"):
            td = tr.find("td")
            if td:
                raw = td.get_text(" ", strip=True)
                return raw.split(" by ")[0].strip()
    return None


def extract_closed_date_bz(soup_act):
    """
    Find closed date where Status->RESOLVED and Resolution->FIXED
    share the same timestamp, even when Bugzilla uses rowspan (3-td rows).
    """
    table = soup_act.find("table", id="bug_activity")
    if not table:
        return ""

    rows = table.find_all("tr")[1:]  # skip header
    events = []
    last_when = None

    for tr in rows:
        tds = tr.find_all("td")
        if len(tds) == 5:
            # Full row: who, when, what, removed, added
            last_when = tds[1].get_text(strip=True)
            what = tds[2].get_text(strip=True)
            removed = tds[3].get_text(strip=True)
            added = tds[4].get_text(strip=True)
        elif len(tds) == 3:
            # Rowspan row: what, removed, added (reuse last_when)
            what = tds[0].get_text(strip=True)
            removed = tds[1].get_text(strip=True)
            added = tds[2].get_text(strip=True)
        else:
            continue

        if last_when:
            events.append((last_when, what, removed, added))

    # Find first timestamp where Status->RESOLVED and Resolution->FIXED
    for i in range(len(events) - 1):
        when1, what1, rem1, add1 = events[i]
        when2, what2, rem2, add2 = events[i + 1]
        if (
            what1 == "Status"
            and add1 == "RESOLVED"
            and what2 == "Resolution"
            and add2 == "FIXED"
            and when1 == when2
        ):
            return when1

    return ""


def fetch_apache_bug_dates(bug_id):
    url_bug = f"https://bz.apache.org/bugzilla/show_bug.cgi?id={bug_id}"
    rb = requests.get(url_bug, cookies=APACHE_BZ_COOKIES)
    soup_bug = BeautifulSoup(rb.text, "html.parser")
    reported = extract_reported(soup_bug)
    title = (
        soup_bug.find("span", id="short_desc_nonedit_display") or soup_bug.find("title")
    ).get_text(strip=True)
    url_act = f"https://bz.apache.org/bugzilla/show_activity.cgi?id={bug_id}"
    ra = requests.get(url_act, cookies=APACHE_BZ_COOKIES)
    soup_act = BeautifulSoup(ra.text, "html.parser")
    closed = extract_closed_date_bz(soup_act)
    return {
        "repo": "apachehttpd",
        "opened": reported,
        "closed": closed,
        "url": url_bug,
        "title": title,
    }


def fetch_apache_bugzilla_bugs(bug_ids):
    out = []
    for bug_id in bug_ids:
        try:
            rec = fetch_apache_bug_dates(str(bug_id))
            print(bug_id, rec["opened"], rec["closed"], rec["title"])
            out.append(rec)
        except Exception as e:
            print(f"Error {bug_id}: {e}")
    return out


# ========== MAIN ==========


def main():
    all_issues = []
    # -- GitHub --
    all_issues.extend(fetch_github_issues("curl/curl"))
    all_issues.extend(fetch_github_issues("openssl/openssl", label="issue: bug report"))
    all_issues.extend(fetch_github_issues("nginx/nginx", label="bug"))
    all_issues.extend(fetch_github_issues("redis/redis", title_contains="[BUG]"))
    all_issues.extend(fetch_github_issues("Mbed-TLS/mbedtls", label="type:Bug") or fetch_github_issues("Mbed-TLS/mbedtls", label="bug"))
    all_issues.extend(fetch_github_issues("sudo-project/sudo"))

    # -- GitLab --
    all_issues.extend(fetch_gitlab_wireshark())

    # -- Jira (MariaDB) --
    all_issues.extend(fetch_mariadb_jira())
    #
    # -- Apache Bugzilla --
    apache_bug_ids = [
        35652,
        35768,
        44384,
        45103,
        54578,
        59561,
        62477,
        62543,
        63074,
        63923,
        64208,
        69257,
        69672,
        69773,
        69985,
        44758,
        50848,
        52670,
        53037,
        53669,
        54269,
        54309,
        54653,
        54813,
        54976,
        55401,
        56250,
        57777,
        57819,
        57878,
        58892,
        58984,
        59658,
        59944,
        59949,
        60182,
        60377,
        60479,
        61218,
        62031,
        62167,
        62184,
        62213,
        62227,
        62300,
        62322,
        62450,
        62663,
        62678,
        63342,
        63380,
        63638,
        63693,
        63716,
        63961,
        64094,
        64307,
        64342,
        64361,
        64372,
        64458,
        64481,
        64511,
        64596,
        64656,
        64880,
        64881,
        64882,
        64886,
        64888,
        64889,
        64892,
        64895,
        64896,
        64898,
        64899,
        64900,
        64901,
        64902,
        64903,
        64905,
        64906,
        64907,
        64996,
        65014,
        65038,
        65054,
        65055,
        65056,
        65057,
        65060,
        65088,
        65092,
        65121,
        65122,
        65123,
        65132,
        65145,
        65242,
        65243,
        65247,
        65252,
        65477,
        65593,
        65722,
        66153,
        66332,
        66341,
        66372,
        66375,
        66405,
        66477,
        66478,
        66648,
        66652,
        66812,
        67770,
        68130,
        68327,
        69092,
        69256,
        69326,
        69329,
        69549,
        69627,
        69638,
        69640,
        69647,
        69651,
        69775,
        69840,
        69851,
        69854,
        69891,
        69959,
        69981,
        70006,
        70013,
        16811,
        22484,
        30259,
        14104,
        70015,
        70020,
        70018,
        60247,
        66566,
        70019,
        70016,
        70014,
        70017,
    ]
    all_issues.extend(fetch_apache_bugzilla_bugs(apache_bug_ids))

    # -- Output CSV --
    fieldnames = ["repo", "opened", "resolved", "closed", "url", "title"]
    with open("all_bugs.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for issue in all_issues:
            writer.writerow(issue)
    print(f"\n[all_bugs.csv] Wrote {len(all_issues)} bugs total")


if __name__ == "__main__":
    main()
