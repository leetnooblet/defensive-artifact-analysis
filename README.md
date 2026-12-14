# Defensive Artifact Analysis

A local, defensive-only workflow for suspicious files, captures, logs, and public threat reports. It was written from scratch. It does not copy or depend on any third-party skill pack.

## Invoke it

Say something like:

- "Use defensive artifact analysis on this file. It came from X, and I need to know whether to hunt for it."
- "Turn this public threat report into a behavior chain and draft detections."
- "Triage these logs around the fake CAPTCHA report. Static and read-only only."

Include provenance, authorization, relevant dates and time zone, and the decision you need to make.

## Local helper

```bash
python3 scripts/static_triage.py /path/to/artifact
```

The helper uses only the Python standard library. It reads one regular file, refuses symlinks and oversized files, hashes it, calculates entropy, identifies conservative type hints, extracts bounded and redacted strings, gives limited PE header facts, and lists ZIP metadata without extraction.

## It will

- Preserve evidence and record hashes.
- Route PE/DLL, .NET, script text, documents/archives, PCAP, firmware, logs, and public reports.
- Separate facts, inferences, and unknowns.
- Produce evidence reports, indicator tables, and draft YARA, Sigma, and Wazuh detections.
- Focus detections on durable behavior and name false positives.

## It will not

- Execute, detonate, emulate, debug, or instrument samples.
- Upload samples, make network lookups, contact infrastructure, or scan targets.
- Pentest, develop exploits, bypass EDR or antivirus, extract credentials, or create persistence.
- Install tools, register MCP servers, edit global configuration, or suppress safety checks.
- Change security platforms, endpoints, DNS, firewalls, or any other live system.

Dynamic analysis and detection deployment are separate decisions. Neither is performed by this skill.

## Limitations

This is conservative static triage, not full reverse engineering and not a malware verdict. PCAP, firmware, PDF, OLE, and most archive handling are intentionally shallow; ZIP support is metadata only. String redaction is heuristic. YARA, Sigma, and Wazuh output is draft material that requires local review and testing before deployment.

## License

Personal, educational, and internal defensive use is permitted under the limited-use [LICENSE](LICENSE). Resale, redistribution, rebranding, published derivatives, and inclusion in products, skill packs, courses, or paid services require prior written permission.
