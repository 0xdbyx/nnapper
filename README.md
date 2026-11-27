# Nnapper

**An Nmap GUI wrapper for recoverable port scanning.**

Nnapper runs real [Nmap](https://nmap.org/) processes through a local browser GUI or CLI. It breaks long scans into manageable batches, recovers failed work, tracks scan progress and public egress-IP changes, and preserves the evidence for later review.

**Version:** 1.0.0 · **Requirements:** Python 3.11+, Nmap, Linux/POSIX

## Why Nnapper?

- **Recover failed scans** — Per-batch timeouts, retries, recursive batch splitting, persistent jobs, pause/resume, and previous-result preservation when reruns fail.
- **Know your public egress IP** — Timestamped IPv4/IPv6 observations at scan start, during execution, on resume, and at completion, including IP-change history.
- **Find open ports, then identify services and versions** — TCP SYN/connect and UDP scans discover open ports across full/custom ranges first. Requested Nmap `-sV` and NSE follow-up then runs only on discovered open TCP ports; UDP follow-up also includes uncertain (`open|filtered` or unclassified) ports.
- **Control concurrent jobs** — Named job groups, global/per-job/per-IP worker limits, independent target controls, rate caps, adaptive throttling, and per-IP randomized port groups or batch order.
- **Review FQDN targets first** — Select and pin resolved IPv4/IPv6 addresses, apply exclusions, and see advisory CDN/WAF edge hints before scanning.
- **Follow meaningful progress** — Per-IP and whole-job port coverage, batch status, failed attempts, service detection, and historical console output.
- **Keep complete evidence** — Original Nmap commands and attempts, stdout/stderr, XML, offline HTML, XLSX, CSV, Nmap/GNmap, source-IP history, and per-IP or whole-job ZIP downloads.
- **Keep history across updates** — Local SQLite storage, saved scan artifacts and documented upgrade procedures. No hosted service or cloud database required.

*Egress-IP observations come from public HTTP lookups; they cannot prove the source IP seen by every target. CDN/WAF hints are advisory, not verified blocking detection.*

## Quick start

Install Nmap and Python 3.11 or later, then extract the release ZIP or clone this repository:

```bash
./nnapper
```

Open **http://127.0.0.1:8765**. On POSIX, the bundled launcher may request `sudo` in your terminal. Nnapper is designed for one local operator; do not expose its browser API directly to untrusted networks.

1. Select **New scan** and enter a supported Nmap command, such as `nmap -sT -Pn -p 22,80,443`.
2. Enter authorized IPs/FQDNs, then choose **Preview targets**. For FQDNs, select the IPs and **Confirm IPs & review plan**.
3. Select **Start scan**. Monitor progress, control individual targets, and download the results.

To create separate jobs with the same scan settings, use headings in the Targets box:

```text
[Job: External]
app.example.com
api.example.com

[Job: Internal]
192.0.2.10
192.0.2.11
```

Groups with no eligible IPs are skipped. Unnamed jobs use their generated job ID.

**Port grouping:** Sequential groups keep nearby ports together. Randomized groups assign a different reproducible port mix to each IP; separately enabled batch-order shuffling also varies per IP. Every requested port is covered, and saved assignments are reused for retries and resumes. Small selections may coincidentally produce the same groups.

## CLI

```bash
./nnapper plan --command 'nmap -sT -Pn -p 22,80,443' --targets-file targets.txt
./nnapper run --command 'nmap -sT -Pn -p 22,80,443' --targets-file targets.txt --concurrency 3
```

Only supported Nmap arguments are accepted. See [Supported Nmap commands](docs/SUPPORTED_NMAP.md).

## Outputs and scan history

Choose HTML, XLSX, CSV, Nmap, GNmap, XML, and console outputs. Each IP has its own ZIP; **Download all outputs** creates a named, timestamped job archive with consolidated results, per-IP packages, original attempts, and historical evidence.

By default, the bundled launcher stores jobs and original evidence under **`./nnapper-data/`**, which Git ignores. To use the same history with a new release folder, pass the *same absolute* data path:

```bash
./nnapper --data-dir /absolute/path/to/existing/nnapper-data
```

**Stop Nnapper and back up the whole data directory before updating.** See [Updating without losing scan history](docs/UPGRADING.md).

Use Nnapper only on systems you are authorized to test. An automatic diagnosis of whether your source IP was blocked mid-scan is **not** implemented.

## Credits

Clanked this using Chatgpt

**License:** [MIT](LICENSE). Nmap is installed separately and has its own license.
