# har-triage

When a Jira or Confluence Cloud page breaks, three teams can each blame the other two: your network and security team, Atlassian, and the app vendor. This script reads a HAR file and sorts every failed or slow request by who owns the fix, so the ticket goes to the right team with specifics attached.

```bash
python har_triage.py page.har
python har_triage.py page.har --sanitize page.clean.har
python har_triage.py page.har --service Shopify=shopify.com,myshopify.com
```

- **Your network / security team**: requests that never completed (`net::ERR_*`, status 0), proxy authentication (407), slow DNS, TCP or TLS.
- **Atlassian support**: failures on `*.atlassian.net`, `*.atlassian.com` and other Atlassian hosts.
- **App vendor**: failures on any other host, with Forge apps (`*.atlassian-dev.net`) marked separately.

Requests the page cancelled itself (`net::ERR_ABORTED`) and `data:` or `blob:` URLs
are not counted as failures.

## Other services

Atlassian is the default. `--service NAME=domain[,domain]` sorts by any other
service instead: its domains and their subdomains go under "NAME support", everything
else under third parties. Repeat it for several services.

```bash
python har_triage.py page.har --service GitHub=github.com,githubusercontent.com
python har_triage.py page.har --service OpenAI=openai.com,chatgpt.com
```

## Your HAR file contains your session

A HAR export includes cookies and tokens that can log someone in as you. This script runs locally and uploads nothing. The report never prints header values, cookies, query strings or request bodies.

`--sanitize` builds a new file from a short list of fields the triage needs: method, scheme, host and path, status, sizes, MIME type and timings. Header names stay, their values go. Everything else is dropped: cookies, bodies, query strings, URL fragments, `;jsessionid=`-style path parameters, `user:password@`, redirect targets, page titles, WebSocket frames and any field the list does not name. The report from the sanitized copy is the same as from the original.

URL paths are kept, because they are what support needs to see. If your service puts a token or an email address in the path, it is still there, so read the sanitized file before you send it. Send it only through the vendor's support channel. Do not post any HAR, raw or sanitized, anywhere public.

**Before 2 December 2026** `--sanitize` blanked header and cookie values but kept page titles, redirect targets, `user:password@` in URLs, URL fragments, query parameter names, path parameters and unknown fields. If you sent a file sanitized by an older version, check it for those, and sign out of the affected sessions to end them.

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
