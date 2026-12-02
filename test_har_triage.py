"""Tests for har_triage.py. Run: python -m unittest test_har_triage"""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import har_triage as ht  # noqa: E402


def entry(url, status=200, wait=80, dns=0, connect=0, ssl=0, blocked=0, error=None,
          started="2026-09-10T09:00:00.000Z"):
    e = {
        "startedDateTime": started,
        "time": wait + dns + connect + ssl + blocked,
        "request": {
            "method": "GET",
            "url": url,
            "headers": [{"name": "Authorization", "value": "Bearer SECRET-TOKEN-123"},
                        {"name": "Cookie", "value": "cloud.session.token=SECRET-COOKIE"}],
            "cookies": [{"name": "cloud.session.token", "value": "SECRET-COOKIE"}],
            "queryString": [{"name": "jwt", "value": "SECRET-JWT"}],
        },
        "response": {
            "status": status,
            "headers": [{"name": "Set-Cookie", "value": "atlassian.xsrf.token=SECRET-XSRF"}],
            "cookies": [],
            "content": {"size": 10, "text": "SECRET-BODY"},
        },
        "timings": {"blocked": blocked, "dns": dns, "connect": connect, "ssl": ssl,
                    "send": 1, "wait": wait, "receive": 2},
    }
    if error:
        e["response"]["_error"] = error
    return e


SAMPLE = {"log": {"entries": [
    entry("https://acme.atlassian.net/rest/api/3/issue/ABC-1?jwt=SECRET-JWT"),
    entry("https://acme.atlassian.net/rest/api/3/search", status=503),
    entry("https://abc123.cdn.prod.atlassian-dev.net/forge/app/index.js", wait=6400),
    entry("https://connect.somevendor.io/panel/render", status=500),
    entry("https://connect.somevendor.io/assets/app.js", dns=2600),
    entry("https://tracker.example.com/pixel", status=0, error="net::ERR_NAME_NOT_RESOLVED"),
    entry("https://acme.atlassian.net/gateway/api/graphql", status=407),
]}}


class ClassifyOwner(unittest.TestCase):
    def test_atlassian_hosts(self):
        self.assertEqual(ht.classify_owner("acme.atlassian.net"), "atlassian")
        self.assertEqual(ht.classify_owner("api.atlassian.com"), "atlassian")

    def test_forge_is_vendor_code_on_atlassian_infra(self):
        self.assertEqual(ht.classify_owner("abc.cdn.prod.atlassian-dev.net"), "forge")

    def test_other_hosts_are_vendor(self):
        self.assertEqual(ht.classify_owner("connect.somevendor.io"), "vendor")


class Findings(unittest.TestCase):
    def setUp(self):
        self.findings = ht.analyze(SAMPLE)

    def by(self, kind):
        return [f for f in self.findings if f["kind"] == kind]

    def test_server_errors_attributed_to_host_owner(self):
        owners = {(f["owner"], f["status"]) for f in self.by("server_error")}
        self.assertIn(("atlassian", 503), owners)
        self.assertIn(("vendor", 500), owners)

    def test_slow_server_response_on_forge(self):
        slow = self.by("slow_server")
        self.assertEqual(len(slow), 1)
        self.assertEqual(slow[0]["owner"], "forge")

    def test_network_problems_go_to_your_network(self):
        net = self.by("network")
        self.assertEqual(len(net), 3)  # slow DNS, ERR_NAME_NOT_RESOLVED, 407 proxy
        self.assertTrue(all(f["escalate_to"] == "network" for f in net))

    def test_healthy_request_produces_no_finding(self):
        paths = [f["path"] for f in self.findings]
        self.assertNotIn("/rest/api/3/issue/ABC-1", paths)


class NoSecretsLeak(unittest.TestCase):
    def test_report_contains_no_secrets(self):
        report = ht.render_report(ht.analyze(SAMPLE), total=len(SAMPLE["log"]["entries"]))
        for secret in ("SECRET-TOKEN-123", "SECRET-COOKIE", "SECRET-JWT", "SECRET-XSRF", "SECRET-BODY"):
            self.assertNotIn(secret, report)

    def test_sanitize_strips_all_secrets(self):
        clean = json.dumps(ht.sanitize(SAMPLE))
        for secret in ("SECRET-TOKEN-123", "SECRET-COOKIE", "SECRET-JWT", "SECRET-XSRF", "SECRET-BODY"):
            self.assertNotIn(secret, clean)
        # structure and timings must survive for analysis
        self.assertEqual(len(ht.sanitize(SAMPLE)["log"]["entries"]), len(SAMPLE["log"]["entries"]))

    def test_cli_writes_sanitized_copy(self):
        with tempfile.TemporaryDirectory() as d:
            src, dst = os.path.join(d, "in.har"), os.path.join(d, "out.har")
            with open(src, "w", encoding="utf-8") as f:
                json.dump(SAMPLE, f)
            ht.main([src, "--sanitize", dst])
            with open(dst, encoding="utf-8") as f:
                self.assertNotIn("SECRET", f.read())


class Robustness(unittest.TestCase):
    def one(self, *a, **k):
        return ht.analyze({"log": {"entries": [entry(*a, **k)]}})

    def test_lookalike_hosts_are_not_forge(self):
        for h in ("atlassian-dev.net.evil.com", "notatlassian-dev.net"):
            self.assertEqual(ht.classify_owner(h), "vendor")

    def test_cancelled_and_non_http_are_ignored(self):
        self.assertEqual(self.one("https://a.com/", status=0, error="net::ERR_ABORTED"), [])
        self.assertEqual(self.one("data:text/plain,SECRET", status=0), [])

    def test_null_fields_do_not_crash(self):
        ht.analyze({"log": {"entries": [None, {"request": None, "response": None, "timings": None},
                                        {"request": {"url": "https://[bad"}}]}})

    def test_not_a_har_is_an_error(self):
        for bad in ({}, [], {"log": None}):
            self.assertRaises(ValueError, ht.analyze, bad)

    def test_sanitize_is_an_allowlist(self):
        e = entry("https://u:SECRET@a.com:8443/p?q=SECRET#access_token=SECRET")
        e["comment"] = e["unknown"] = "SECRET"
        e["_webSocketMessages"] = [{"data": "SECRET"}]
        e["response"]["redirectURL"] = "https://a.com/cb?code=SECRET"
        e["response"]["content"]["comment"] = "SECRET"
        e["request"]["postData"] = {"text": "SECRET"}
        e["request"]["queryString"].append({"name": "eyJ.SECRET", "value": ""})
        e["request"]["url"] = "https://u:SECRET@a.com:8443/p;jsessionid=SECRET?q=SECRET#access_token=SECRET"
        har = {"log": {"pages": [{"id": "p", "title": "https://a.com/?t=SECRET"}], "x": "SECRET", "entries": [e]}}
        clean = ht.sanitize(har)
        self.assertNotIn("SECRET", json.dumps(clean))
        self.assertEqual(clean["log"]["entries"][0]["request"]["url"], "https://a.com:8443/p")
        report = ht.render_report(ht.analyze({"log": {"entries": [entry("https://a.com/x;jsessionid=SECRET", status=500)]}}), 1)
        self.assertNotIn("SECRET", report)

    def test_sanitized_copy_gives_the_same_report(self):
        self.assertEqual(ht.analyze(ht.sanitize(SAMPLE)), ht.analyze(SAMPLE))

    def test_sanitize_refuses_to_overwrite_the_source(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(SystemExit):
            src = os.path.join(d, "in.har")
            with open(src, "w", encoding="utf-8") as f:
                json.dump(SAMPLE, f)
            ht.main([src, "--sanitize", src])


class OtherServices(unittest.TestCase):
    SVC = {"Shopify": ["shopify.com", "myshopify.com"]}

    def test_owner(self):
        for host, want in (("acme.myshopify.com", "Shopify"), ("shopify.com", "Shopify"),
                           ("notshopify.com", "vendor"), ("acme.atlassian.net", "vendor")):
            self.assertEqual(ht.classify_owner(host, self.SVC), want)

    def test_report_section(self):
        har = {"log": {"entries": [entry("https://acme.myshopify.com/x", status=503),
                                   entry("https://app.example.com/x", status=500)]}}
        text = ht.render_report(ht.analyze(har, self.SVC), 2, self.SVC)
        self.assertIn("## Shopify support  (1)", text)
        self.assertIn("## Other hosts (third parties)  (1)", text)

    def test_repeated_service_name_merges(self):
        with mock.patch.object(ht, "render_report", return_value="") as rr, \
                tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "in.har")
            with open(src, "w", encoding="utf-8") as f:
                json.dump(SAMPLE, f)
            ht.main([src, "--service", "Shop=shop.com", "--service", "Shop=shopcdn.net"])
        self.assertEqual(rr.call_args.kwargs["services"], {"Shop": ["shop.com", "shopcdn.net"]})

    def test_bad_service_argument(self):
        for bad in ("x", "x=", "=a.com", "x=https://a.com/", "network=a.com"):
            self.assertRaises(ht.argparse.ArgumentTypeError, ht._service, bad)


if __name__ == "__main__":
    unittest.main()
