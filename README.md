# OpenSearch SOC Lab

A containerised SIEM lab built with **Docker Desktop** and **OpenSearch 2.19** to practise SOC log
investigation: searching, filtering and pivoting through security events in **OpenSearch Dashboards**
using DQL (Dashboards Query Language), SQL and PPL.

It sits alongside my other SIEM labs, so the same analyst skills are practised on three platforms:
[Splunk SOC lab](https://github.com/krishnagokul8778-debug/soc-detection-lab) ·
[Wazuh SOC lab](https://github.com/krishnagokul8778-debug/wazuh-soc-lab) · OpenSearch (this repo).

## Lab setup

| Component | Details |
|---|---|
| Container platform | Docker Desktop 4.99 on Windows 11 (WSL 2 backend) |
| SIEM engine | OpenSearch 2.19.0, single node, port 9200 |
| Analyst interface | OpenSearch Dashboards 2.19.0, port 5601 (Discover, Dev Tools, Query Workbench) |
| Data | 644 synthetic security events over 11 days: logons, file-share access, password changes, network transfers, process creation, email gateway logs |
| Config | [`lab/docker-compose.yml`](lab/docker-compose.yml) |

```
Log data (NDJSON) ──POST /_bulk──► OpenSearch :9200 (stores + searches) ◄──► Dashboards :5601 ◄── analyst (browser)
                                   └──────────── both run as containers in Docker Desktop ────────────┘
```

## Investigations

| ID | Scenario | Category | Key evidence | Status |
|---|---|---|---|---|
| INV-001 | Unauthorized file sharing (insider data leak) | File access | Event 5145, `authorized:no`, external destination IP | ✅ Solved |
| INV-002 | Password reset abuse | Account management | 7 × Event 4724 on one account in 7 minutes | ✅ Solved |
| INV-003 | Suspicious encrypted file transfer | Network | ~2.9 GB over SFTP on port 2222 to an external IP | ✅ Solved |
| INV-004 | Malicious process execution | Process | Look-alike `svch0st.exe` launched by Word, C2 on port 4444 | ✅ Solved |
| INV-005 | Phishing email | Email | Look-alike sender domain, delivered, user clicked the link | ✅ Solved |

Full investigations with queries, findings and screenshots: [Investigations-Report.md](Investigations-Report.md)
and [evidence/](evidence/).

## Documents

- [Lab-Setup-Writeup.md](Lab-Setup-Writeup.md) — how the lab was built and the problems I solved
- [Investigations-Report.md](Investigations-Report.md) — investigation write-ups

## Skills practised

- Building a SIEM with Docker Compose and checking it through the REST API (`GET /_cluster/health`, `_count`)
- Bulk-importing NDJSON log data through Dev Tools
- Time-range control, field top-values, outlier hunting and pivoting in Discover
- DQL filters: exact match, wildcards, numeric ranges, grouped `or` conditions
- Extracting and validating evidence (JSON view, Base64 decoding)

## Scope

All data is synthetic and the lab runs only on my own machine. Flag/verification values are redacted.
