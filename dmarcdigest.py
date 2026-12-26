#!/usr/bin/env python3
"""dmarcdigest - read DMARC aggregate reports and show what is really happening.

DMARC aggregate reports (the XML files your rua= address receives, usually
zipped as .xml.gz) are hard to read one by one. This reads a folder of them and
answers the three questions that decide your next policy move:

  * which sources send as the domain, and how much
  * which of them fail DMARC, so you know who breaks when you enforce
  * what the published policy actually did with the failures

Usage:
    python3 dmarcdigest.py report.xml
    python3 dmarcdigest.py reports/*.xml.gz
    python3 dmarcdigest.py report.xml --json
    python3 dmarcdigest.py report.xml --top 5

Exit codes:
    0  reports parsed
    2  usage problem, unreadable file or malformed report

Standard library only. Tested on Python 3.10.
"""

import glob
import gzip
import json
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime, timezone


class ReportError(Exception):
    pass


def _text(node, path, default=None):
    found = node.find(path)
    if found is None or found.text is None:
        return default
    return found.text.strip()


def _read_bytes(path):
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        raise ReportError("cannot read %s: %s" % (path, exc))
    if data[:2] == b"\x1f\x8b":
        try:
            data = gzip.decompress(data)
        except OSError as exc:
            raise ReportError("%s looks gzipped but will not decompress: %s" % (path, exc))
    return data


def _epoch_to_utc(value):
    """Turn a report's unix timestamp into a readable UTC date, or None."""
    if not value:
        return None
    try:
        stamp = int(value)
    except ValueError:
        return None
    return datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def parse_report(path):
    """Parse one aggregate report file. Returns a dict with meta and rows."""
    data = _read_bytes(path)
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ReportError("%s is not valid XML: %s" % (path, exc))
    if root.tag != "feedback":
        raise ReportError("%s is not a DMARC aggregate report (root element is <%s>, expected <feedback>)" % (path, root.tag))

    meta = {
        "file": path,
        "org_name": _text(root, "report_metadata/org_name"),
        "report_id": _text(root, "report_metadata/report_id"),
        "date_begin": _text(root, "report_metadata/date_range/begin"),
        "date_end": _text(root, "report_metadata/date_range/end"),
        "policy": {},
    }
    for key in ("date_begin", "date_end"):
        raw = meta.get(key)
        meta[key + "_utc"] = _epoch_to_utc(raw)
    policy_node = root.find("policy_published")
    if policy_node is not None:
        meta["policy"] = {
            "domain": _text(policy_node, "domain"),
            "p": _text(policy_node, "p"),
            "sp": _text(policy_node, "sp"),
            "pct": _text(policy_node, "pct"),
            "adkim": _text(policy_node, "adkim"),
            "aspf": _text(policy_node, "aspf"),
        }

    rows = []
    for index, record in enumerate(root.findall("record"), 1):
        row = record.find("row")
        if row is None:
            raise ReportError("%s record %d has no <row>" % (path, index))
        try:
            count = int(_text(row, "count", "0"))
        except ValueError:
            raise ReportError("%s record %d has a non-numeric count" % (path, index))
        evaluated = row.find("policy_evaluated")
        identifiers = record.find("identifiers")
        auth = record.find("auth_results")

        dkim_results = []
        spf_results = []
        if auth is not None:
            for dkim in auth.findall("dkim"):
                dkim_results.append({
                    "domain": _text(dkim, "domain"),
                    "selector": _text(dkim, "selector"),
                    "result": (_text(dkim, "result") or "").lower(),
                })
            for spf in auth.findall("spf"):
                spf_results.append({
                    "domain": _text(spf, "domain"),
                    "result": (_text(spf, "result") or "").lower(),
                })

        rows.append({
            "source_ip": _text(row, "source_ip"),
            "count": count,
            "disposition": (_text(evaluated, "disposition") if evaluated is not None else None),
            "dkim_eval": (_text(evaluated, "dkim") if evaluated is not None else None),
            "spf_eval": (_text(evaluated, "spf") if evaluated is not None else None),
            "header_from": _text(identifiers, "header_from") if identifiers is not None else None,
            "envelope_from": _text(identifiers, "envelope_from") if identifiers is not None else None,
            "dkim_auth": dkim_results,
            "spf_auth": spf_results,
            "report": path,
        })
    return {"meta": meta, "rows": rows}


def load_reports(paths):
    reports = []
    for path in paths:
        reports.append(parse_report(path))
    return reports


def expand_paths(arguments):
    """Expand globs, and accept a directory of reports."""
    paths = []
    for argument in arguments:
        matches = sorted(glob.glob(argument))
        if not matches:
            raise ReportError("no file matches %s" % argument)
        for match in matches:
            paths.append(match)
    return paths


def passed(row):
    """DMARC passes when the policy evaluation shows aligned DKIM or SPF pass."""
    return (row.get("dkim_eval") or "").lower() == "pass" or (row.get("spf_eval") or "").lower() == "pass"


def summarize(reports):
    """Group every row by the From domain across all reports."""
    domains = {}

    def domain_bucket(name):
        if name not in domains:
            domains[name] = {
                "domain": name,
                "messages": 0,
                "passing": 0,
                "failing": 0,
                "dispositions": defaultdict(int),
                "sources": {},
                "policies": set(),
                "reports": set(),
            }
        return domains[name]

    for report in reports:
        policy = report["meta"].get("policy") or {}
        published = policy.get("domain")
        for row in report["rows"]:
            name = row.get("header_from") or published or "unknown"
            bucket = domain_bucket(name)
            bucket["messages"] += row["count"]
            bucket["reports"].add(report["meta"]["file"])
            if published:
                bucket["policies"].add((policy.get("p") or "?", policy.get("pct") or "100"))
            ok = passed(row)
            if ok:
                bucket["passing"] += row["count"]
            else:
                bucket["failing"] += row["count"]
            disposition = (row.get("disposition") or "none").lower()
            bucket["dispositions"][disposition] += row["count"]

            source = bucket["sources"].setdefault(row["source_ip"] or "unknown", {
                "ip": row["source_ip"] or "unknown",
                "messages": 0,
                "passing": 0,
                "failing": 0,
                "reasons": set(),
                "envelope": set(),
                "dispositions": set(),
            })
            source["messages"] += row["count"]
            if ok:
                source["passing"] += row["count"]
            else:
                source["failing"] += row["count"]
                source["reasons"].add(failure_reason(row))
                source["dispositions"].add(disposition)
            if row.get("envelope_from"):
                source["envelope"].add(row["envelope_from"])

    for bucket in domains.values():
        bucket["dispositions"] = dict(bucket["dispositions"])
        bucket["policies"] = sorted(bucket["policies"])
        bucket["reports"] = sorted(bucket["reports"])
        for source in bucket["sources"].values():
            source["reasons"] = sorted(source["reasons"])
            source["envelope"] = sorted(source["envelope"])
            source["dispositions"] = sorted(source["dispositions"])
    return domains


def failure_reason(row):
    parts = []
    spf = (row.get("spf_eval") or "none").lower()
    dkim = (row.get("dkim_eval") or "none").lower()
    parts.append("SPF %s" % spf)
    parts.append("DKIM %s" % dkim)
    detail = []
    for item in row.get("spf_auth", []):
        detail.append("spf:%s=%s" % (item["domain"], item["result"]))
    for item in row.get("dkim_auth", []):
        detail.append("dkim:%s=%s" % (item["domain"], item["result"]))
    if detail:
        return "%s (%s)" % (", ".join(parts), ", ".join(detail))
    return ", ".join(parts)


def format_text(domains, top=None, report_count=0):
    lines = []
    if report_count:
        lines.append("%d report file(s) read." % report_count)
    for name in sorted(domains, key=lambda key: domains[key]["messages"], reverse=True):
        bucket = domains[name]
        total = bucket["messages"]
        percent = (bucket["passing"] * 100.0 / total) if total else 0.0
        lines.append("")
        lines.append("%s  %d message(s) from %d source(s)" % (name, total, len(bucket["sources"])))
        if bucket["policies"]:
            policy_text = ", ".join("p=%s pct=%s" % (p, pct) for p, pct in bucket["policies"])
            lines.append("  published policy: %s" % policy_text)
        lines.append("  passing DMARC: %d (%.1f%%)" % (bucket["passing"], percent))
        lines.append("  failing DMARC: %d (%.1f%%)" % (bucket["failing"], 100.0 - percent if total else 0.0))
        if bucket["dispositions"]:
            taken = ", ".join("%s=%d" % (key, value) for key, value in sorted(bucket["dispositions"].items()))
            lines.append("  what receivers did: %s" % taken)

        failing = [s for s in bucket["sources"].values() if s["failing"] > 0]
        failing.sort(key=lambda s: s["failing"], reverse=True)
        if failing:
            lines.append("  sources failing DMARC (these break if you enforce):")
            for source in failing[:top] if top else failing:
                envelope = (" envelope=%s" % ",".join(source["envelope"])) if source["envelope"] else ""
                lines.append("    %-16s %5d msg  %s%s" % (
                    source["ip"], source["failing"], "; ".join(source["reasons"]), envelope))
        else:
            lines.append("  no failing sources in these reports.")

        sources = sorted(bucket["sources"].values(), key=lambda s: s["messages"], reverse=True)
        lines.append("  all sources:")
        for source in sources[:top] if top else sources:
            lines.append("    %-16s %5d msg  %d pass / %d fail" % (
                source["ip"], source["messages"], source["passing"], source["failing"]))
    return "\n".join(lines)


def to_json(domains, reports):
    payload = {
        "reports": [report["meta"] for report in reports],
        "domains": {},
    }
    for name, bucket in domains.items():
        payload["domains"][name] = {
            "messages": bucket["messages"],
            "passing": bucket["passing"],
            "failing": bucket["failing"],
            "dispositions": bucket["dispositions"],
            "published_policies": [{"p": p, "pct": pct} for p, pct in bucket["policies"]],
            "sources": sorted(bucket["sources"].values(), key=lambda s: s["messages"], reverse=True),
        }
    return payload


def main(argv):
    args = list(argv)
    as_json = False
    top = None
    positional = []
    index = 0
    while index < len(args):
        argument = args[index]
        if argument == "--json":
            as_json = True
        elif argument == "--top":
            index += 1
            if index >= len(args):
                sys.stderr.write("--top needs a number\n")
                return 2
            try:
                top = int(args[index])
            except ValueError:
                sys.stderr.write("--top needs a number\n")
                return 2
            if top <= 0:
                sys.stderr.write("--top needs a positive number\n")
                return 2
        elif argument.startswith("-"):
            sys.stderr.write("unknown option %s\n" % argument)
            return 2
        else:
            positional.append(argument)
        index += 1

    if not positional:
        sys.stderr.write(__doc__)
        return 2

    try:
        paths = expand_paths(positional)
        reports = load_reports(paths)
    except ReportError as exc:
        sys.stderr.write("%s\n" % exc)
        return 2

    domains = summarize(reports)
    if not domains:
        sys.stderr.write("The reports parsed but contain no records.\n")
        return 2

    if as_json:
        print(json.dumps(to_json(domains, reports), indent=2))
    else:
        print(format_text(domains, top=top, report_count=len(reports)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
