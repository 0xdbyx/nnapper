# Supported Nmap commands

Nnapper supports **TCP SYN/connect, UDP, and mixed TCP/UDP scans of IPv4/IPv6 addresses and FQDNs**. It resolves names into a saved numeric address set, parses one command into arguments and invokes the configured Nmap executable directly. It does not execute a shell, expand shell substitutions, or read files named in the command.

## Command and stage changes

For this input:

```text
nmap -p- -sS -sCV 192.0.2.10 -oA original
```

Nnapper runs discovery batches equivalent to `nmap -sS -p <batch> 192.0.2.10`, then one enrichment command equivalent to `nmap -sS -sC -sV -p <all-discovered-open-ports> 192.0.2.10`. The runner adds its own output arguments and unique output paths.

- Every process has **one IP target**. Imported targets form one flat list, with port batching and a shared process concurrency limit.
- `-sC`, `-sV`, and `--script` move to enrichment. Their script/version modifiers move with them. Other supported scan options apply to both stages.
- Enrichment rescans the selected ports. It does not import discovery states; services can change between stages.
- A missing scan type becomes explicit `-sT`, with a plan warning. `-sU` alone remains UDP only. Combine UDP with one supported TCP type, such as `-sSU` or `-sT -sU`; `-sUCV` also requests default scripts and version detection.
- A leading `sudo` remains visible in the command field and preview examples. Start the bundled application with `./nnapper`: on POSIX its launcher requests root privileges through system sudo when needed. Any password prompt appears in the terminal. Nmap children inherit the runner's privileges, so their actual argv and console evidence do not invoke a second sudo process per batch. Preview notation does not grant privileges to an unprivileged application entry point.
- An explicit `-6` requires IPv6 targets. For a mixed list, omit it; the worker selects IPv6 separately for each IPv6 target.
- FQDN input selects the first IPv4 answer by default, or the first IPv6 answer with `-6`. `--resolve-all` selects every returned address of that family. The planner consumes this flag; each child still receives one pinned numeric IP.

Launcher help, version, and plan previews stay unprivileged. Automatic elevation applies to GUI/server startup and `run`. It belongs to the bundled launcher; native Windows and installed `nnapper` / `python -m nnapper` entry points retain their existing privilege behavior. UDP and SYN require raw-packet privileges on Unix. Running as root does not change Nnapper's explicit `-sT` default when no scan type was chosen.

## Accepted options

Options requiring a value must receive one. Long value options also accept `--option=value`. Unsupported options fail planning instead of being guessed.

| Purpose | Supported forms |
|---|---|
| Scan and enrichment | `-sS`, `-sT`, `-sU`, `-sC`, `-sV`; combinations such as `-sCV`, `-sSU`, `-sTU`, `-sUCV` |
| Port selection | Omitted `-p` (Nmap default), `--top-ports N`, `-F`, `-p-`, `-p 22,80,443`, `-p1-1000`, `-p T:80,443,U:53,161`, `--exclude-ports <numeric-list>` with optional `T:`/`U:` qualifiers |
| Target input | Inline numeric targets or FQDNs, `--resolve-all`, `-iL <name>` with supplied target text, `--exclude <targets>`, `--excludefile <name>` with supplied exclusion text |
| Timing template | `-T0` through `-T5`, `-T <0–5-or-name>` |
| Timing values | `--host-timeout`, `--min-rtt-timeout`, `--max-rtt-timeout`, `--initial-rtt-timeout`, `--scan-delay`, `--max-scan-delay`, `--stats-every` |
| Numeric controls | `--max-retries`, `--min-rate`, `--max-rate`, `--min-parallelism`, `--max-parallelism`, `--min-hostgroup`, `--max-hostgroup` |
| Common switches | `-n`, `-Pn`, `-r`, `--reason`, `--packet-trace`, `--disable-arp-ping`, `--send-ip`, `--send-eth`, `--system-dns`, `--defeat-rst-ratelimit` |
| Discovery probes | `-PE`, `-PP`, `-PM`, `-PR`; `-PS`, `-PA`, `-PU`, `-PY`, `-PO` with optional numeric lists attached directly, such as `-PS80,443` |
| Interface/network values | `-e <interface>`, `-g <port>`, `--source-port <port>`, `--dns-servers <servers>` for numeric-only jobs, `--nsock-engine <engine>` |
| Verbosity/debugging | `-v`, repeated `v`, `-v0`–`-v9`; equivalent `-d` forms |
| Enrichment values | `--script <expression>`, `--script-args <arguments>`, `--script-timeout <duration>`, `--version-intensity <0–9>` |
| Enrichment switches | `--version-light`, `--version-all`, `--version-trace`, `--script-trace` |
| Replaced output options | `-oA`, `-oX`, `-oN`, `-oG`, `-oS`, each followed by a separate output path |

Port selections are deduplicated and sorted by protocol and number. Port `0` is accepted explicitly; `-p-` means 1–65535 for each selected protocol. Count batching places remainder items in the final batches: single-protocol ports 1–3 in two batches become `[1]` and `[2,3]`. Excess batch counts are reduced to the number of pairs, with a warning.

An unqualified mixed list applies to both protocols: `-sSU -p 53,161` selects four pairs. A qualifier is sticky: `-p T:22,80,U:53,123,161` selects TCP 22/80 and UDP 53/123/161. `-p` qualifiers require the corresponding scan type; `-p U:53` does not enable UDP by itself. Explicit protocol-qualified exclusions can also cover host-discovery probes of another protocol, and remain qualified when a child scans only one protocol.

For omitted `-p`, `--top-ports N` (1–65535 per protocol), or `-F`, Nnapper asks installed Nmap for its exact selected TCP/UDP sets. The restricted invocation uses `-sT`, `-sU`, or both, followed by `-n -Pn -oX - -iL -`, empty standard input, and only the selected port mode/exclusions. No targets, NSE, interface or other user scan options enter the probe. Each protocol's XML scaninfo is validated. Planning is bounded to eight seconds plus cleanup and 2 MiB per output stream. UDP probing can require privileges even with no targets; GUI previews inherit launcher privileges, while standalone `plan` remains unelevated. Explicit numeric previews do not execute Nmap.

Nmap applies exclusions while choosing ranked ports; Nnapper does not choose the top N first and then subtract them. Use one port-selection mode per command: combining `-p` with `--top-ports` or `-F` is rejected. Repeated `--exclude-ports` is rejected; combine the values in one comma-separated argument. An empty resulting set is a validation error. Saved jobs pin the selected ports and do not query the service database again on retry/resume.

## Target lists and limits

Paste or upload whitespace/comma-separated entries. Blank lines and `#` comments are accepted. These forms are supported:

```text
192.0.2.10
192.0.2.0/30
192.0.2.10-20
192.0.2.10-192.0.2.20
2001:db8::1
2001:db8::/126
2001:db8::1-2001:db8::a
app.example.com
api.example.com.
```

CIDRs include every address, including IPv4 network/broadcast addresses. Inline targets and supplied list text are combined, deduplicated, and filtered by exclusions. File names supplied with `-iL` or `--excludefile` are informational: their contents must be supplied separately. Invalid entries stop planning with their source/line; they are not silently skipped.

The limit is 100,000 unique target IPs after exclusions, and 100,000 input target/exclusion entries. Oversized jobs fail without truncation. URLs, hostname/CIDR forms, single-label names, wildcard names/octet patterns such as `*.example.com` or `192.0.*.1`, and scoped IPv6 addresses such as `fe80::1%eth0` are not supported.

DNS snapshots are also limited to 1,024 returned addresses per name and 100,000 returned address entries in total. The aggregate count includes repeated addresses under different names because those remain distinct evidence records. Limits fail the plan explicitly; they do not truncate names or answers. Candidate addresses retain the initial first/all selection, while selected addresses show only those left after exclusions. Excluding a first answer does not make Nnapper choose the next answer automatically.

FQDNs use lower-case ASCII/IDNA form, with a trailing dot accepted. Each unique name is resolved once with the OS resolver; the absolute form avoids search-suffix expansion. DNS records, address-family selection, selected addresses and exclusion addresses are recorded. Exclusion names remove all returned addresses of the selected family. Any failed lookup blocks planning and identifies the input name. `--dns-servers` is rejected when FQDNs are present rather than silently ignored. `-n` does not disable required forward resolution.

The GUI retains the reviewed plan server-side for 15 minutes and submits its single-use token when creating the job. The API rejects changed configurations or expired/reused previews. API clients that create a ready job without preview resolve once during creation and can inspect that saved job before starting. CLI `plan` and `run` each resolve independently; a run's address set is fixed for its entire lifetime, including retries and resume.

Targets in an individual job form a flat IP list. The GUI also accepts `[Job: Name]` headers to create independent jobs using the same scan settings. Legacy `target_mode` and `target_value` configuration fields, and their hidden CLI flags, are ignored with a warning; existing jobs remain readable using their original data directory.

## Explicitly unsupported

- SCTP/IP-protocol port scans and TCP scan techniques other than `-sS`/`-sT`.
- `-A`, `-O`, and `--traceroute`; their host-level behavior is not transparently preserved by this workflow.
- `--port-ratio` and service-name port expressions. Use numeric ports or supported default/top/fast selection.
- `--open`, because hidden host/port evidence prevents reliable coverage validation. Nnapper retains the full output and separately presents discovered open ports.
- `--resume`, `--append-output`, `--datadir`, `--script-updatedb`, and `--script-args-file`.
- NSE `newtargets` arguments, shell operators/pipelines/redirects, command substitution, executable paths, and additional sudo options.
- Any unlisted option. Nnapper reports the unsupported option rather than silently dropping it.

## Output and NSE limitations

Each attempt retains its own normal, XML, and grepable output triplet. Replaced output paths appear as plan warnings. **Raw XML documents are never concatenated into a purported single Nmap XML scan.** The readable transcript preserves whole command/output blocks; timestamps appear on command lines. Console selection supplies root-level named `console.txt` and `service-nse.txt` transcripts in each target ZIP and in the whole-job ZIP. See [Outputs and scan history](../README.md#outputs-and-scan-history) for report formats and archives.

The enrichment stage retains context **on that one IP**. TCP candidates are confirmed discovery opens. UDP candidates also include `open|filtered` and unclassified aggregate results so version probing does not miss potentially open services. `-sV` is only used when requested. Enrichment is never split by port, and every hostname context receives the full discovery candidate set. A failed or unfinished discovery batch blocks follow-up; successful coverage with uncertain UDP states does not.

UDP `open|filtered` is not confirmed open. Exact explicit states or validated aggregate protocol/port metadata can establish a port's state; an unmappable aggregate remains unclassified. Successful service results can clear ambiguity or add confirmed opens. Confirmed-open summaries retain positive observations across attempts; the originals show later changes and contradictions. Failed attempts never contribute findings or coverage.

This workflow is not equivalent to every unsplit NSE command: scripts can depend on omitted ports or other hosts, and host/pre/post scripts execute per invocation. Nnapper does not sandbox NSE scripts. If the complete candidate set is empty, enrichment is skipped, so the original command's host-level script behavior is not automatically reproduced.

Multiple names sharing an IP share discovery but receive separate full-candidate service/NSE tasks. An explicitly supplied numeric IP adds a bare-IP task. Named tasks supply `http.host` and `tls.servername` defaults, preserving user overrides and other script arguments. These affect scripts using the corresponding NSE library options; they do not populate every script's target-name field, modify core `-sV` probes, or guarantee identical behavior to passing the name directly to every script. Inspect actual script output when virtual-host identity matters.

One failed hostname service context does not suppress the other queued contexts for that IP. The target reaches final success only when all its required contexts succeed; failed attempts remain in the same IP's originals and transcript. Each manifest records the relevant DNS mapping and per-attempt hostname context. Original Nmap files remain unmodified.

Nmap's host/script timeouts are distinct from Nnapper's process deadline. A host timeout can omit results; a script timeout can omit script output. UDP does not cause Nnapper to increase the deadline or change timing, delay, rate or retry settings automatically. Increasing concurrency increases aggregate scan activity: Nmap's rate options apply to each invocation and do not govern every scan phase.

Official references: [scan types and privileges](https://nmap.org/book/man-port-scanning-techniques.html), [UDP states and version refinement](https://nmap.org/book/scan-methods-udp-scan.html), [target and DNS behavior](https://nmap.org/book/man-target-specification.html), [HTTP Host argument](https://nmap.org/nsedoc/lib/http.html), [TLS SNI argument](https://nmap.org/nsedoc/lib/tls.html), [Nmap output formats](https://nmap.org/book/man-output.html), [NSE usage and phases](https://nmap.org/book/nse-usage.html), [timing and performance](https://nmap.org/book/man-performance.html), and [port specification](https://nmap.org/book/man-port-specification.html).
