# har-triage

When a Jira or Confluence Cloud page breaks, three teams can each blame the other two: your network and security team, Atlassian, and the app vendor. This script reads a HAR file and sorts every failed or slow request by who owns the fix, so the ticket goes to the right team with specifics attached.

```bash
python har_triage.py page.har
python har_triage.py page.har --sanitize page.clean.har
```

- **Your network / security team**: requests that never completed (`net::ERR_*`, status 0), proxy authentication (407), slow DNS, TCP or TLS.
- **Atlassian support**: failures on `*.atlassian.net`, `*.atlassian.com` and other Atlassian hosts.
- **App vendor**: failures on any other host, with Forge apps (`*.atlassian-dev.net`) marked separately.

## Your HAR file contains your session

A HAR export includes cookies and tokens that can log someone in as you. This script runs locally and uploads nothing. The report never prints header values, cookies, query strings or request bodies. `--sanitize` writes a copy with all of them removed, which is the version to attach to a support ticket. Do not post a raw HAR anywhere public.

## Limits

One HAR is one browser at one moment. It shows where a request failed, not why. A clean report does not prove the problem is gone; it proves this capture did not catch it.

## How to capture a HAR

Chrome or Edge: open DevTools (F12), go to the Network tab, tick "Preserve log", reproduce the problem, then right-click in the request list and choose "Save all as HAR".

## Requirements

Python 3.10 or later, standard library only.

```bash
python -m unittest test_har_triage
```

MIT licence.
