"""Tests for har_triage.py. Run: python -m unittest test_har_triage"""

import json
import os
import sys
import tempfile
import unittest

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
        # структура й таймінги мають лишитися для аналізу
        self.assertEqual(len(ht.sanitize(SAMPLE)["log"]["entries"]), len(SAMPLE["log"]["entries"]))

    def test_cli_writes_sanitized_copy(self):
        with tempfile.TemporaryDirectory() as d:
            src, dst = os.path.join(d, "in.har"), os.path.join(d, "out.har")
            with open(src, "w", encoding="utf-8") as f:
                json.dump(SAMPLE, f)
            ht.main([src, "--sanitize", dst])
            with open(dst, encoding="utf-8") as f:
                self.assertNotIn("SECRET", f.read())


if __name__ == "__main__":
    unittest.main()
