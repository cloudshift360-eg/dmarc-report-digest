# dmarc-report-digest

Read DMARC aggregate reports and answer the one question that decides your next policy move: which senders fail DMARC, so who breaks when you stop using `p=none`.

Aggregate reports arrive as XML, usually one file per day per receiver, sometimes dozens a day. Reading them by hand is slow and the totals are easy to get wrong. This reads a folder of them and prints, per domain, how many messages passed, how many failed, what the receivers did with the failures, and which source IPs are responsible.

## What it reads

- DMARC aggregate report XML (`<feedback>` reports, the format defined in RFC 7489 appendix C), plain or gzip-compressed (`.xml.gz`).
- As many files as you point it at: a list, a glob, or a whole folder.
- Nothing leaves the machine. No mailbox access, no network calls, no third-party services.

## Requirements

Python 3.8 or newer. Standard library only, no install step.

## Usage

```bash
python3 dmarcdigest.py report.xml
python3 dmarcdigest.py reports/*.xml.gz
python3 dmarcdigest.py report.xml --json
python3 dmarcdigest.py report.xml --top 5
```

`--top N` limits the source lists to the N largest sources per section, which helps on a report with hundreds of IPs. `--json` prints the same data as JSON for a script or a dashboard.

Example run against the bundled sample report:

```
$ python3 dmarcdigest.py sample-report.xml
1 report file(s) read.

example.com  159 message(s) from 3 source(s)
  published policy: p=none pct=100
  passing DMARC: 124 (78.0%)
  failing DMARC: 35 (22.0%)
  what receivers did: none=159
  sources failing DMARC (these break if you enforce):
    198.51.100.40       35 msg  SPF fail, DKIM fail (spf:bounce.mailer.example=softfail, dkim:mailer.example=fail) envelope=bounce.mailer.example
  all sources:
    192.0.2.25         120 msg  120 pass / 0 fail
    198.51.100.40       35 msg  0 pass / 35 fail
    203.0.113.7          4 msg  4 pass / 0 fail
```

Read that as: three sources send as the domain, 22% of the mail fails DMARC, the policy is `p=none` so all of it was delivered anyway, and one source (`198.51.100.40`, 35 messages, softfail SPF and failed DKIM from `mailer.example`) is what breaks the day the policy becomes `quarantine` or `reject`.

## How the numbers are counted

- **Pass or fail** comes from the report's own `policy_evaluated` block: a message passes DMARC when aligned DKIM passes or aligned SPF passes, which is what the receiver already decided. The script does not re-run alignment itself.
- **Messages** are the sum of the report's `count` fields, not the number of records. One record can stand for thousands of messages.
- **Sources** are grouped by source IP across every report file, so the same sender appearing in 30 daily reports becomes one row with 30 days of volume.
- **"What receivers did"** is the disposition from each record: `none`, `quarantine` or `reject`.
- **Failure reasons** show the evaluated SPF and DKIM result plus the raw `auth_results` entries (for example `spf:bounce.mailer.example=softfail`), so you can see whether the domain was wrong or the authentication itself failed.

## What it does not do

- **It does not fetch your mail or connect to a mailbox.** You give it files. Getting the reports out of the `rua` mailbox is a separate job.
- **It does not check your SPF or DMARC records.** It reads reports about mail that already went out. For the records themselves there is [dmarc-spf-lint](https://github.com/cloudshift360-eg/dmarc-spf-lint).
- **It does not remove duplicate reports.** If the same report is delivered twice, its messages are counted twice.
- **It does not validate reports against the XML schema.** It parses the fields it needs and stops with a clear error if a file is not a report or is not valid XML.
- **It does not interpret forwarding edge cases beyond what the report says.** A message that failed both SPF and DKIM may be legitimate forwarded mail or a spoof; the report cannot tell you which, and neither can this script.
- **It does not guess at "real" senders.** It shows volume and results, not intent.

## Tests

```bash
python3 -m unittest test_dmarcdigest
```

19 unit tests, standard library only, using synthetic reports built inside the tests. Run on Python 3.10.12: 19 tests, all passing. The bundled `sample-report.xml` is synthetic too: `example.com`, documentation-range IPs, and an invented reporter domain, with nothing taken from real traffic. Nothing here has been run against a real mailbox export, because the script never touches a mailbox.

---

Written while doing DMARC and email-security work: https://www.fiverr.com/cloudshift360
