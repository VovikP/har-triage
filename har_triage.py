"""HAR triage: who should look at a broken page — your network, the service, or a third party.

Atlassian Cloud is the default; --service points it at any other service.

Reads a HAR file exported from the browser dev tools and sorts every failed or slow
request by who owns the fix. Works offline; nothing is uploaded anywhere.

HAR files contain session cookies and tokens. The report never prints header
values, cookies, query strings or bodies, and `--sanitize` writes a copy with all
of them removed. URL paths are kept, so look through it before sharing.

Usage:
    python scripts/har_triage.py page.har
    python scripts/har_triage.py page.har --sanitize page.clean.har
"""

import argparse
import json
import os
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


def classify_owner(host: str, services: dict | None = None) -> str:
    host = (host or "").lower()
    if services is not None:
        for name, suffixes in services.items():
            if any(host == x or host.endswith("." + x) for x in suffixes):
                return name
        return "vendor"
    if host == FORGE_MARKER or host.endswith("." + FORGE_MARKER):
        return "forge"
    if host == "atlassian.com" or host.endswith(ATLASSIAN_SUFFIXES):
        return "atlassian"
    return "vendor"


def _t(timings: dict, key: str) -> float:
    v = timings.get(key, 0) or 0
    return v if v > 0 else 0


def _entries(har) -> list[dict]:
    log = har.get("log") if isinstance(har, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise ValueError("not a HAR file: log.entries is missing")
    return [e for e in entries if isinstance(e, dict)]


def _finding(entry: dict, services: dict | None = None) -> dict | None:
    req, resp = entry.get("request") or {}, entry.get("response") or {}
    try:
        parts = urlsplit(req.get("url") or "")
        hostname = parts.hostname or ""
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None  # data:, blob:, chrome-extension: never reach a server
    owner = classify_owner(hostname, services)
    target = owner if services is not None else ESCALATE[owner]
    status = resp.get("status") or 0
    error = resp.get("_error") or ""
    if "ERR_ABORTED" in error or "NS_BINDING_ABORTED" in error:
        return None  # cancelled by the page or the user, not a failure
    tm = entry.get("timings") or {}
    base = {"time": (entry.get("startedDateTime") or "")[:19].replace("T", " "),
            "method": req.get("method", "GET"), "host": hostname,
            "path": _path(parts.path) or "/", "status": status, "owner": owner}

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
        return {**base, "kind": "server_error", "escalate_to": target, "detail": f"HTTP {status}"}
    if status == 429:
        return {**base, "kind": "rate_limited", "escalate_to": target, "detail": "HTTP 429 rate limited"}
    if status in (401, 403):
        return {**base, "kind": "auth", "escalate_to": target,
                "detail": f"HTTP {status} — check permissions/SSO first, then the owner"}
    if _t(tm, "wait") > SLOW_SERVER_MS:
        return {**base, "kind": "slow_server", "escalate_to": target,
                "detail": f"server took {_t(tm, 'wait'):.0f} ms to answer"}
    return None


def analyze(har: dict, services: dict | None = None) -> list[dict]:
    return [f for f in (_finding(e, services) for e in _entries(har)) if f]


def render_report(findings: list[dict], total: int, services: dict | None = None) -> str:
    lines = [f"HAR triage — {total} requests, {len(findings)} with a problem", ""]
    if not findings:
        lines.append("Nothing failed or was slow in this capture. If users still see a problem, "
                     "capture the HAR while it happens.")
        return "\n".join(lines)

    titles = SECTION_TITLES if services is None else {
        "network": SECTION_TITLES["network"], **{n: f"{n} support" for n in services},
        "vendor": "Other hosts (third parties)"}
    for target in titles:
        group = [f for f in findings if f["escalate_to"] == target]
        if not group:
            continue
        lines.append(f"## {titles[target]}  ({len(group)})")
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


def _path(path: str) -> str:
    """Drop ;matrix parameters from every segment: ;jsessionid=... is a session."""
    return "/".join(seg.split(";", 1)[0] for seg in (path or "").split("/"))


def _clean_url(url: str) -> str:
    """Scheme, host and path only: query, fragment and user:password go."""
    try:
        p = urlsplit(url or "")
        if p.scheme not in ("http", "https"):
            return f"{p.scheme}:" if p.scheme else ""
        host = p.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        port = f":{p.port}" if p.port else ""
        return f"{p.scheme}://{host}{port}{_path(p.path)}"
    except ValueError:
        return ""


def _pick(src, keys) -> dict:
    """Only scalar values under known keys."""
    src = src if isinstance(src, dict) else {}
    return {k: src[k] for k in keys if isinstance(src.get(k), (str, int, float, bool))}


def _names(items) -> list[dict]:
    return [{"name": i["name"], "value": ""} for i in items or []
            if isinstance(i, dict) and isinstance(i.get("name"), str)]


def sanitize(har: dict) -> dict:
    """A new HAR built from an allowlist, so an unknown field cannot leak.

    URL paths are kept because triage needs them; a token inside a path stays.
    """
    out = []
    for e in _entries(har):
        req, resp = e.get("request") or {}, e.get("response") or {}
        new = _pick(e, ("startedDateTime", "time", "pageref"))
        new["request"] = {
            **_pick(req, ("method", "httpVersion", "headersSize", "bodySize")),
            "url": _clean_url(req.get("url")), "headers": _names(req.get("headers")),
            "queryString": [], "cookies": []}
        new["response"] = {
            **_pick(resp, ("status", "statusText", "httpVersion", "headersSize", "bodySize", "_error")),
            "headers": _names(resp.get("headers")), "cookies": [],
            "content": _pick(resp.get("content"), ("size", "mimeType", "compression")),
            "redirectURL": _clean_url(resp.get("redirectURL"))}
        new["cache"] = {}
        new["timings"] = _pick(e.get("timings"), ("blocked", "dns", "connect", "ssl", "send", "wait", "receive"))
        out.append(new)
    pages = [{**_pick(p, ("id", "startedDateTime")), "title": "",
              "pageTimings": _pick(p.get("pageTimings"), ("onContentLoad", "onLoad"))}
             for p in har["log"].get("pages") or [] if isinstance(p, dict)]
    tool = {"name": "har_triage", "version": "2"}
    return {"log": {"version": "1.2", "creator": tool, "pages": pages, "entries": out}}


def _service(value: str) -> tuple[str, list[str]]:
    name, _, hosts = value.partition("=")
    name = name.strip()
    suffixes = [h.strip().lower().removeprefix("*.") for h in hosts.split(",") if h.strip()]
    if not name or not suffixes or not all("." in h and "/" not in h for h in suffixes):
        raise argparse.ArgumentTypeError("use NAME=domain[,domain], e.g. Shopify=shopify.com,myshopify.com")
    if name.lower() in ("network", "vendor"):
        raise argparse.ArgumentTypeError(f"{name!r} is reserved")
    return name, suffixes


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("har", help="HAR file exported from browser dev tools")
    ap.add_argument("--sanitize", metavar="OUT", help="write a copy with all secrets removed")
    ap.add_argument("--service", metavar="NAME=DOMAIN[,DOMAIN]", type=_service, action="append",
                    help="triage for this service instead of Atlassian; repeatable")
    args = ap.parse_args(argv)
    services = None
    for name, suffixes in args.service or []:
        services = services or {}
        services.setdefault(name, []).extend(x for x in suffixes if x not in services.get(name, []))
    if args.sanitize and os.path.realpath(args.sanitize) == os.path.realpath(args.har):
        ap.error("--sanitize must write to a different file")

    try:
        with open(args.har, encoding="utf-8-sig") as f:
            har = json.load(f)
        entries = _entries(har)
    except (OSError, ValueError) as e:
        ap.error(f"cannot read {args.har}: {e}")
    if args.sanitize:
        with open(args.sanitize, "w", encoding="utf-8") as f:
            json.dump(sanitize(har), f, indent=1)
    report = render_report(analyze(har, services), total=len(entries), services=services)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(report)
    if args.sanitize:
        print(f"\nSanitized copy written to {args.sanitize}. URL paths are kept: check them before sharing.")


if __name__ == "__main__":
    main()
