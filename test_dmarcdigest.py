#!/usr/bin/env python3
"""Tests for dmarcdigest. Run with: python3 -m unittest test_dmarcdigest"""

import gzip
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import dmarcdigest


def record_xml(source_ip, count, disposition="none", dkim="pass", spf="pass",
               header_from="example.com", envelope_from=None,
               dkim_domain=None, spf_domain=None, dkim_result=None, spf_result=None):
    dkim_domain = dkim_domain or header_from
    spf_domain = spf_domain or header_from
    dkim_result = dkim_result or dkim
    spf_result = spf_result or spf
    envelope = ("<envelope_from>%s</envelope_from>" % envelope_from) if envelope_from else ""
    return """
  <record>
    <row>
      <source_ip>{ip}</source_ip>
      <count>{count}</count>
      <policy_evaluated>
        <disposition>{disposition}</disposition>
        <dkim>{dkim}</dkim>
        <spf>{spf}</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>{header}</header_from>{envelope}
    </identifiers>
    <auth_results>
      <dkim><domain>{dkim_domain}</domain><selector>s1</selector><result>{dkim_result}</result></dkim>
      <spf><domain>{spf_domain}</domain><result>{spf_result}</result></spf>
    </auth_results>
  </record>""".format(ip=source_ip, count=count, disposition=disposition, dkim=dkim, spf=spf,
                      header=header_from, envelope=envelope, dkim_domain=dkim_domain,
                      spf_domain=spf_domain, dkim_result=dkim_result, spf_result=spf_result)


def report_xml(records, domain="example.com", policy="none", pct="100",
               org="example-reporter.net", report_id="r-1"):
    return """<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>{org}</org_name>
    <report_id>{report_id}</report_id>
    <date_range><begin>1766016000</begin><end>1766102400</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>{domain}</domain><p>{policy}</p><sp>{policy}</sp><pct>{pct}</pct>
  </policy_published>{records}
</feedback>""".format(org=org, report_id=report_id, domain=domain, policy=policy,
                     pct=pct, records="".join(records))


class DigestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, name, text, gz=False):
        path = os.path.join(self.tmp, name)
        data = text.encode("utf-8")
        if gz:
            data = gzip.compress(data)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def test_totals_and_pass_fail(self):
        path = self.write("r.xml", report_xml([
            record_xml("192.0.2.1", 10, dkim="pass", spf="pass"),
            record_xml("198.51.100.2", 5, dkim="fail", spf="fail"),
        ]))
        domains = dmarcdigest.summarize(dmarcdigest.load_reports([path]))
        bucket = domains["example.com"]
        self.assertEqual(bucket["messages"], 15)
        self.assertEqual(bucket["passing"], 10)
        self.assertEqual(bucket["failing"], 5)

    def test_dkim_pass_alone_is_a_pass(self):
        path = self.write("r.xml", report_xml([
            record_xml("192.0.2.1", 3, dkim="pass", spf="fail"),
        ]))
        bucket = dmarcdigest.summarize(dmarcdigest.load_reports([path]))["example.com"]
        self.assertEqual(bucket["passing"], 3)
        self.assertEqual(bucket["failing"], 0)

    def test_spf_pass_alone_is_a_pass(self):
        path = self.write("r.xml", report_xml([
            record_xml("192.0.2.1", 7, dkim="fail", spf="pass"),
        ]))
        bucket = dmarcdigest.summarize(dmarcdigest.load_reports([path]))["example.com"]
        self.assertEqual(bucket["passing"], 7)

    def test_failing_sources_are_aggregated_by_ip(self):
        path = self.write("r.xml", report_xml([
            record_xml("198.51.100.9", 4, dkim="fail", spf="fail", dkim_result="fail", spf_result="softfail"),
            record_xml("198.51.100.9", 6, dkim="fail", spf="fail", dkim_result="fail", spf_result="softfail"),
            record_xml("192.0.2.1", 10, dkim="pass", spf="pass"),
        ]))
        bucket = dmarcdigest.summarize(dmarcdigest.load_reports([path]))["example.com"]
        source = bucket["sources"]["198.51.100.9"]
        self.assertEqual(source["messages"], 10)
        self.assertEqual(source["failing"], 10)
        self.assertEqual(source["passing"], 0)
        self.assertTrue(any("SPF fail" in reason for reason in source["reasons"]))
        self.assertTrue(any("softfail" in reason for reason in source["reasons"]))

    def test_multiple_files_merge_under_one_domain(self):
        first = self.write("a.xml", report_xml([record_xml("192.0.2.1", 5)], report_id="a"))
        second = self.write("b.xml", report_xml([record_xml("192.0.2.2", 5)], report_id="b"))
        domains = dmarcdigest.summarize(dmarcdigest.load_reports([first, second]))
        self.assertEqual(domains["example.com"]["messages"], 10)
        self.assertEqual(len(domains["example.com"]["sources"]), 2)
        self.assertEqual(len(domains["example.com"]["reports"]), 2)

    def test_gzip_input_is_read(self):
        path = self.write("r.xml.gz", report_xml([record_xml("192.0.2.1", 2)]), gz=True)
        bucket = dmarcdigest.summarize(dmarcdigest.load_reports([path]))["example.com"]
        self.assertEqual(bucket["messages"], 2)

    def test_glob_expansion(self):
        self.write("one.xml", report_xml([record_xml("192.0.2.1", 1)]))
        self.write("two.xml", report_xml([record_xml("192.0.2.2", 1)]))
        paths = dmarcdigest.expand_paths([os.path.join(self.tmp, "*.xml")])
        self.assertEqual(len(paths), 2)

    def test_glob_with_no_match_raises(self):
        with self.assertRaises(dmarcdigest.ReportError):
            dmarcdigest.expand_paths([os.path.join(self.tmp, "*.xml")])

    def test_malformed_xml_raises(self):
        path = self.write("bad.xml", "<feedback><record>")
        with self.assertRaises(dmarcdigest.ReportError):
            dmarcdigest.parse_report(path)

    def test_wrong_root_element_raises(self):
        path = self.write("other.xml", "<html><body>not a report</body></html>")
        with self.assertRaises(dmarcdigest.ReportError):
            dmarcdigest.parse_report(path)

    def test_date_range_is_also_readable(self):
        path = self.write("r.xml", report_xml([record_xml("192.0.2.1", 1)]))
        meta = dmarcdigest.parse_report(path)["meta"]
        self.assertEqual(meta["date_begin"], "1766016000")
        self.assertEqual(meta["date_begin_utc"], "2025-12-18 00:00 UTC")
        self.assertEqual(meta["date_end_utc"], "2025-12-19 00:00 UTC")

    def test_published_policy_is_captured(self):
        path = self.write("r.xml", report_xml([record_xml("192.0.2.1", 1)], policy="quarantine", pct="50"))
        meta = dmarcdigest.parse_report(path)["meta"]
        self.assertEqual(meta["policy"]["p"], "quarantine")
        self.assertEqual(meta["policy"]["pct"], "50")
        bucket = dmarcdigest.summarize(dmarcdigest.load_reports([path]))["example.com"]
        self.assertEqual(bucket["policies"], [("quarantine", "50")])

    def test_dispositions_are_counted(self):
        path = self.write("r.xml", report_xml([
            record_xml("198.51.100.3", 9, disposition="quarantine", dkim="fail", spf="fail"),
            record_xml("192.0.2.1", 1, disposition="none", dkim="pass", spf="pass"),
        ], policy="quarantine"))
        bucket = dmarcdigest.summarize(dmarcdigest.load_reports([path]))["example.com"]
        self.assertEqual(bucket["dispositions"]["quarantine"], 9)
        self.assertEqual(bucket["dispositions"]["none"], 1)

    def test_text_output_mentions_domain_and_sources(self):
        path = self.write("r.xml", report_xml([
            record_xml("198.51.100.3", 9, dkim="fail", spf="fail"),
            record_xml("192.0.2.1", 1, dkim="pass", spf="pass"),
        ]))
        domains = dmarcdigest.summarize(dmarcdigest.load_reports([path]))
        text = dmarcdigest.format_text(domains, report_count=1)
        self.assertIn("example.com", text)
        self.assertIn("198.51.100.3", text)
        self.assertIn("published policy: p=none", text)

    def test_top_limits_sources_listed(self):
        records = [record_xml("198.51.100.%d" % i, i, dkim="fail", spf="fail") for i in range(1, 6)]
        path = self.write("r.xml", report_xml(records))
        domains = dmarcdigest.summarize(dmarcdigest.load_reports([path]))
        text = dmarcdigest.format_text(domains, top=2, report_count=1)
        listed = [line for line in text.splitlines() if line.strip().startswith("198.51.100.")]
        self.assertEqual(len(listed), 4)  # two in the failing list, two in the all-sources list

    def test_json_output(self):
        path = self.write("r.xml", report_xml([record_xml("192.0.2.1", 5)]))
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = dmarcdigest.main([path, "--json"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(code, 0)
        self.assertIn("example.com", payload["domains"])
        self.assertEqual(payload["domains"]["example.com"]["messages"], 5)
        self.assertEqual(payload["reports"][0]["report_id"], "r-1")

    def test_no_arguments_exits_two(self):
        buffer = io.StringIO()
        with redirect_stderr(buffer):
            code = dmarcdigest.main([])
        self.assertEqual(code, 2)

    def test_missing_file_exits_two(self):
        buffer = io.StringIO()
        with redirect_stderr(buffer):
            code = dmarcdigest.main([os.path.join(self.tmp, "nope.xml")])
        self.assertEqual(code, 2)

    def test_bundled_sample_report_parses(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample-report.xml")
        domains = dmarcdigest.summarize(dmarcdigest.load_reports([path]))
        bucket = domains["example.com"]
        self.assertEqual(bucket["messages"], 159)
        self.assertEqual(bucket["passing"], 124)
        self.assertEqual(bucket["failing"], 35)


if __name__ == "__main__":
    unittest.main()
