# OpenSearch SOC Lab — Build Write-up

How I built a local SIEM with Docker Desktop and OpenSearch on a Windows 11 laptop, and the problems I
had to solve on the way.

## 1. Environment

| Item | Value |
|---|---|
| Host | Windows 11 Pro, Intel Core 5 120U (x64), 16 GB RAM |
| Container platform | Docker Desktop 4.99 (AMD64 build), per-user install, WSL 2 backend |
| SIEM | OpenSearch 2.19.0 + OpenSearch Dashboards 2.19.0 |

## 2. Install Docker Desktop

1. Checked the CPU architecture (Settings → System → About → "x64-based processor") and downloaded the
   **AMD64** installer from docker.com.
2. Chose **per-user installation** with the **WSL 2** backend.

### Problem 1 — "Virtual Machine Platform" not enabled

The installer stopped with *"One prerequisite is not fulfilled"*. A per-user install has no admin rights,
so it cannot turn on the Windows **Virtual Machine Platform** feature that WSL 2 needs.

**Fix:** in an elevated terminal

```
wsl --install --no-distribution
```

### Problem 2 — the feature still showed as disabled

After "restarting", `wsl --status` still reported that Virtual Machine Platform was off, and the
last boot time had not changed. A **Shut down** with Windows Fast Startup resumes the old kernel session,
so the feature change was never applied.

**Fix:** a real **Start → Power → Restart**. After that the installer completed and Docker Desktop showed
*Engine running*.

### Problem 3 — several installer copies running

Double-clicking the installer while it was still unpacking started more than ten copies, each showing
*"Another instance is already running"*. Closing the duplicate dialogs and keeping the single
"Installing Docker Desktop" window solved it.

## 3. Deploy OpenSearch with Docker Compose

[`lab/docker-compose.yml`](lab/docker-compose.yml) defines two containers:

| Container | Port | Role |
|---|---|---|
| `opensearch-node` | 9200 (REST API), 9600 | Search engine — stores and searches the logs |
| `opensearch-dashboards` | 5601 | Web interface (Discover, Dev Tools, Visualize) |

Key settings: `discovery.type=single-node`, a 1 GB Java heap to stay inside the laptop's RAM, and the
security plugin disabled because the lab is local-only. A named volume keeps the data across restarts.

```
docker compose up -d
```

Verification:

```
curl http://localhost:9200                    → version 2.19.0
curl http://localhost:9200/_cluster/health    → "status": "green"
http://localhost:5601                         → Dashboards loads
```

## 4. Load log data

- Created the index with an explicit **mapping**: `@timestamp` as `date`, `src_ip`/`dest_ip` as `ip`,
  identifiers such as `username`, `hostname` and `event_type` as `keyword`, and `message` as `text`.
- Imported the events with the **Bulk API** in NDJSON format (`{"index":{}}` line + document line),
  then checked the result in Dev Tools:

```
GET /soc-exam-practice-01/_count
```

- Created an **index pattern** with `@timestamp` as the time field so Discover can show it.

Larger files are imported in batches of about 100 events in Dev Tools, because pasting thousands of lines
at once can freeze the console.

## 5. Analyst lessons from using Discover

| Issue I hit | Cause | Lesson |
|---|---|---|
| "No results" right after opening Discover | Default time range was *Last 15 minutes* | Always set an **absolute** time range covering the whole dataset |
| Event count lower than expected | A relative range ("Last 7 days") cut off the oldest events | Check the hits count against `_count` |
| `protocol:ssh` returned nothing | `keyword` fields are case-sensitive | Use the exact value (`SSH`), or check it in the field's top values |
| A query typed into the wrong box did nothing | "Search field names" only filters the field list | Queries go in the **Search** bar marked **DQL** |
| Top values showed only 5 categories | Top values come from a 500-document sample | A rare value (often the attack) may not appear — query it directly |
| A DQL error on `<` | Placeholder characters were left in the query | Replace every placeholder with a real value |
| Event times looked shifted | Dashboards shows times in the browser's time zone (IST, UTC+5:30) | Confirm whether a question gives times in UTC or local time |

## 6. Result

A working, repeatable SIEM lab that starts with one click in Docker Desktop and is used for the
investigations in [Investigations-Report.md](Investigations-Report.md).
