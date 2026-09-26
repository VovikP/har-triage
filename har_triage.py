"""HAR triage: who should look at a broken Atlassian Cloud page — your network, Atlassian, or the app vendor.

Reads a HAR file exported from the browser dev tools and sorts every failed or slow
request by who owns the fix. Works offline; nothing is uploaded anywhere.

HAR files contain session cookies and tokens. The report never prints header
values, cookies, query strings or bodies, and `--sanitize` writes a copy with all
of them removed, safe to attach to a support ticket.

Usage:
    python scripts/har_triage.py page.har
    python scripts/har_triage.py page.har --sanitize page.clean.har
"""

import argparse
import copy
import json
import sys
from urllib.parse import urlsplit

ATLASSIAN_SUFFIXES = (".atlassian.net", ".atlassian.com", ".atl-paas.net", ".jira.com")
FORGE_MARKER = "atlassian-dev.net"

# thresholds in milliseconds
SLOW_SERVER_MS = 3000
SLOW_DNS_MS = 1000
SLOW_CONNECT_MS = 2000
SLOW_SSL_MS = 2000
SLOW_BLOCKED_MS = 3000

ESCALATE = {"atlassian": "atlassian", "forge": "vendor", "vendor": "vendor"}
SECTION_TITLES = {
    "network": "Your network / security team",
    "atlassian": "Atlassian support",
    "vendor": "App vendor",
}


def classify_owner(host: str) -> str:
    host = (host or "").lower()
    if FORGE_MARKER in host:
        return "forge"
    if host == "atlassian.com" or host.endswith(ATLASSIAN_SUFFIXES):
        return "atlassian"
    return "vendor"


def _t(timings: dict, key: str) -> float:
    v = timings.get(key, 0) or 0
    return v if v > 0 else 0


def _finding(entry: dict) -> dict | None:
    req, resp = entry.get("request", {}), entry.get("response", {})
    parts = urlsplit(req.get("url", ""))
    owner = classify_owner(parts.hostname)
    status = resp.get("status", 0)
    error = resp.get("_error") or ""
    tm = entry.get("timings", {})
    base = {"time": entry.get("startedDateTime", "")[:19].replace("T", " "),
            "method": req.get("method", "GET"), "host": parts.hostname or "",
            "path": parts.path or "/", "status": status, "owner": owner}

    net_reason = None
    if status == 0 or error:
        net_reason = error or "request never completed (status 0)"
    elif status == 407:
        net_reason = "407 proxy authentication required"
    elif _t(tm, "dns") > SLOW_DNS_MS:
        net_reason = f"slow DNS {_t(tm, 'dns'):.0f} ms"
    elif _t(tm, "connect") > SLOW_CONNECT_MS:
        net_reason = f"slow TCP connect {_t(tm, 'connect'):.0f} ms"
    elif _t(tm, "ssl") > SLOW_SSL_MS:
        net_reason = f"slow TLS handshake {_t(tm, 'ssl'):.0f} ms"
    elif _t(tm, "blocked") > SLOW_BLOCKED_MS:
        net_reason = f"queued in browser {_t(tm, 'blocked'):.0f} ms"
    if net_reason:
        return {**base, "kind": "network", "escalate_to": "network", "detail": net_reason}

    if status >= 500:
        return {**base, "kind": "server_error", "escalate_to": ESCALATE[owner], "detail": f"HTTP {status}"}
    if status == 429:
        return {**base, "kind": "rate_limited", "escalate_to": ESCALATE[owner], "detail": "HTTP 429 rate limited"}
    if status in (401, 403):
        return {**base, "kind": "auth", "escalate_to": ESCALATE[owner],
                "detail": f"HTTP {status} — check permissions/SSO first, then the owner"}
    if _t(tm, "wait") > SLOW_SERVER_MS:
        return {**base, "kind": "slow_server", "escalate_to": ESCALATE[owner],
                "detail": f"server took {_t(tm, 'wait'):.0f} ms to answer"}
    return None


def analyze(har: dict) -> list[dict]:
    entries = har.get("log", {}).get("entries", [])
    return [f for f in (_finding(e) for e in entries) if f]


def render_report(findings: list[dict], total: int) -> str:
    lines = [f"HAR triage — {total} requests, {len(findings)} with a problem", ""]
    if not findings:
        lines.append("Nothing failed or was slow in this capture. If users still see a problem, "
                     "capture the HAR while it happens.")
        return "\n".join(lines)

    for target in ("network", "atlassian", "vendor"):
        group = [f for f in findings if f["escalate_to"] == target]
        if not group:
            continue
        lines.append(f"## {SECTION_TITLES[target]}  ({len(group)})")
        hosts = sorted({f["host"] for f in group})
        if target == "vendor":
            lines.append("Hosts: " + ", ".join(hosts))
            if any(f["owner"] == "forge" for f in group):
                lines.append("Note: *.atlassian-dev.net is a Forge app — vendor code running on Atlassian infrastructure.")
        for f in group[:15]:
            lines.append(f"- {f['time']}  {f['method']} {f['host']}{f['path']}  -> {f['detail']}")
        if len(group) > 15:
            lines.append(f"- … and {len(group) - 15} more")
        lines.append("")

    lines.append("Limits: one HAR is one browser at one moment. It shows where a request failed, "
                 "not the root cause. Query strings, headers, cookies and bodies are not printed.")
    return "\n".join(lines)


def sanitize(har: dict) -> dict:
    clean = copy.deepcopy(har)
    for e in clean.get("log", {}).get("entries", []):
        for part in (e.get("request", {}), e.get("response", {})):
            for h in part.get("headers", []):
                h["value"] = ""
            part["cookies"] = []
            for k in [k for k in part if k.startswith("_") and k != "_error"]:
                part.pop(k)
        req = e.get("request", {})
        if "url" in req:
            req["url"] = req["url"].split("?", 1)[0]
        for q in req.get("queryString", []):
            q["value"] = ""
        req.pop("postData", None)
        content = e.get("response", {}).get("content", {})
        content.pop("text", None)
        for k in [k for k in e if k.startswith("_")]:
            e.pop(k)
    return clean


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("har", help="HAR file exported from browser dev tools")
    ap.add_argument("--sanitize", metavar="OUT", help="write a copy with all secrets removed")
    args = ap.parse_args(argv)

    with open(args.har, encoding="utf-8-sig") as f:
        har = json.load(f)
    if args.sanitize:
        with open(args.sanitize, "w", encoding="utf-8") as f:
            json.dump(sanitize(har), f, indent=1)
    entries = har.get("log", {}).get("entries", [])
    report = render_report(analyze(har), total=len(entries))
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(report)
    if args.sanitize:
        print(f"\nSanitized copy written to {args.sanitize}")


if __name__ == "__main__":
    main()
