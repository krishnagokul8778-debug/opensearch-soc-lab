# OpenSearch SOC Lab — Investigations Report

Log investigations in **OpenSearch Dashboards → Discover** on the index `soc-exam-practice-01`
(644 events, 1–11 Dec 2026). Each investigation follows the same SOC workflow:

```
Set time range → find the category → filter → spot the outlier → narrow to a few hits
      → open the document (JSON view) → extract each value → cross-check against decoys
```

| # | Scenario | Key evidence | Result |
|---|---|---|---|
| INV-001 | Unauthorized file sharing | Event 5145, `authorized:no`, external `dest_ip` | Solved |
| INV-002 | Password reset abuse | 7 × Event 4724 on one account in 7 minutes, encoded value | Solved |
| INV-003 | Suspicious encrypted file transfer | SFTP over SSH on port 2222, ~2.9 GB to an external IP | Solved |

---

## INV-001 — Unauthorized File Sharing (Insider Data Leak)

**Task:** review the file-access logs, find the unauthorized file-sharing activity, and identify the user
responsible, the affected host, the source and destination IP addresses, and the verification value
recorded with the event.

### Investigation steps

1. **Time range:** Show dates → Absolute → `Dec 1, 2026 00:00` to `Dec 12, 2026 23:59`
   (644 hits — matches `GET /<index>/_count`).
2. **Find the category:** opened the **top values** of `event_category` (hover → ⓘ). File access made up
   about 13% of the sample.

   ![Top values of the category field](evidence/INV-001-02-category-top-values.png)

3. **Filter the category:**
   ```
   event_category:file_access
   ```
   About 75 events, almost all routine `file_share_access` on public/project shares.
4. **Spot the outlier:** the top values of `event_type` showed one rare value,
   `unauthorized_file_share`. Filtering on it:
   ```
   event_category:file_access and event_type:unauthorized_file_share
   ```
   **1 hit.**
5. **Extract the evidence** from the expanded document (JSON tab, copied rather than retyped).
6. **Cross-check:** searched `authorized:no` to see the surrounding activity.

   ![Discover with the selected columns](evidence/INV-001-01-discover-all-events.png)

### Findings

| Item | Value |
|---|---|
| User | `d.mathew` |
| Hostname | `FIN-WS-04` |
| Source IP | `192.168.20.47` (internal workstation) |
| Destination IP | `185.199.110.153` (**external**) |
| Event ID | 5145 (detailed file share access) |
| Share | `\\FIN-WS-04\Shared_Out` (ad-hoc share) — file `Finance_Export.zip` |
| Verification value | `CTF{REDACTED}` |

### Timeline (from `authorized:no`)

| Time (IST) | Event |
|---|---|
| Dec 5, ~02:11–02:16 | `d.mathew` copies `Q4_Salaries.xlsx`, `Client_Contracts.zip`, `Bank_Details.csv` from the restricted `\\FILE-SRV-01\Finance_Confidential` share (Event 5145, `authorized:no`) |
| Dec 5, 02:18 | The data is re-shared from `FIN-WS-04` to the external IP `185.199.110.153` (severity critical) |

### Decoy avoided

The same user also had a document with a verification value on an **authorized** share
(`\\FILE-SRV-01\Projects`, `authorized:yes`, low severity). It matches the user and host but not the
"unauthorized" condition, so it is not the answer. Applying **every** condition from the task and
confirming the hits count was 1 avoided it.

### Analysis

Restricted finance data was copied **outside business hours** and then shared to a host **outside the
company network** — an insider data leak / exfiltration pattern.

- **MITRE ATT&CK:** T1039 (Data from Network Shared Drive), T1048 (Exfiltration Over Alternative Protocol)
- **Response:** disable `d.mathew`'s access pending review, block `185.199.110.153`, remove the ad-hoc
  share on `FIN-WS-04`, and check what else the account accessed.

### Lessons

- A **rare `event_type`** inside a large category is often the attack — top values point straight to it.
- The **destination IP differs** between the copy events (internal file server) and the leak event
  (external host). Read which event the question is about before copying a value.
- Always confirm the **hits count** after each filter.

---

## INV-002 — Password Reset Abuse

**Task:** an alert reported that one employee's password was reset repeatedly by another account within a
short period. Identify the targeted user, the host, the account that performed the resets, the number of
resets, and the verification value linked to the activity.

### Key concept

| Event ID | Meaning | Normal? |
|---|---|---|
| 4723 | A user **changed their own** password | Routine |
| 4724 | An account **reset another user's** password | Routine once; suspicious when repeated on one account |

### Investigation steps

1. **Time range:** Absolute, `Dec 1, 2026 00:00` → `Dec 12, 2026 23:30` (644 hits).
2. **Find the category:** top values of `event_category` → `account_management` (19 events).
3. **Separate the two event types:** top values of `event_id` showed both 4723 and 4724.
   Filtering on resets only:
   ```
   event_category:account_management and event_id:4724
   ```
   **7 hits.** The histogram showed all of them in a single spike on Dec 7.
4. **Columns:** added `username`, `hostname`, `changed_by`, `severity` and `message` to compare the
   7 rows side by side — same user, same host, same performing account every time.
5. **Spot the odd row:** six messages were identical; the **last** one had extra text,
   `ref=` followed by a scrambled string, and its severity was raised from `high` to `critical`.
6. **Decode:** the string used only letters and digits, so I treated it as **Base64** and decoded it
   locally in PowerShell:
   ```powershell
   [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("<encoded value>"))
   ```
   The result was the verification value.

### Findings

| Item | Value |
|---|---|
| Targeted user | `a.varghese` |
| Hostname | `HR-WS-02` |
| Performed by | `helpdesk` |
| Number of resets | 7 (Event 4724, all `success`) |
| Source → destination | `192.168.20.66` → `192.168.20.5` (both internal) |
| Verification value | `CTF{REDACTED}` (stored Base64-encoded in the message) |

### Timeline (Dec 7, 2026)

| Time (IST) | Time (UTC) | Event |
|---|---|---|
| 08:42:00 | 03:12:00 | First reset of `a.varghese` by `helpdesk` (severity high) |
| 08:43:15 – 08:48:15 | 03:13:15 – 03:18:15 | Five more resets, exactly **75 seconds** apart |
| 08:49:30 | 03:19:30 | Seventh reset, severity **critical**, encoded reference in the message |

### Decoy avoided

`a.varghese` also has one **Event 4723** on Dec 3 — the user changing their own password. It matches the
user name but not the condition "reset **by another account**", so it was excluded. Counting it would have
given 8 instead of 7.

### Analysis

A help-desk account is allowed to reset passwords, so a single 4724 is normal. Here, seven resets hit one
HR user in seven minutes, **before office hours**, at a perfectly regular 75-second interval — which points
to a **script**, not a person working a ticket. Either the `helpdesk` account is compromised or it is being
misused to take over `a.varghese`.

- **MITRE ATT&CK:** T1098 (Account Manipulation), T1078 (Valid Accounts — abuse of the help-desk account)
- **Response:** disable `a.varghese` and reset its password through a verified channel, disable and
  investigate `helpdesk` (where did it log in from?), review `HR-WS-02`, and alert on more than 3 × 4724
  for one account within 10 minutes.

### Lessons

- **The event ID says what happened** — logs never say "reset" in plain words; 4724 vs 4723 does.
- `action:success` is not always good: for resets, success means the takeover **worked**.
- The **histogram spike** is a quick way to spot a burst before reading any rows.
- Encoded values must be **decoded before submitting**; Base64 often ends with `=` but not always.
- Copy values from the JSON tab — a one-letter typo in a user name makes the answer wrong.

---

## INV-003 — Suspicious Encrypted File Transfer

**Task:** the network team reported a large amount of encrypted outbound traffic outside working hours.
Identify the sending host and user, the source and destination IP addresses, the protocol and port, the
number of suspicious transfer sessions, and the verification value linked to the activity.

### Key concept

With encrypted traffic the **content is hidden** — the analyst can still see **who** sent it, **where** it
went, **how** (protocol/port) and **how much** (bytes). Those four are enough to spot exfiltration.

### Investigation steps

1. **Time range:** Absolute, `Dec 1, 2026 00:00` → `Dec 12, 2026 23:30` (644 hits).
2. **Map the question's words to fields:** "network" → `event_category`, "encrypted" → `encryption` /
   `protocol`, "outbound" → `dest_ip`, "large" → `bytes_transferred`, "outside hours" → time.
3. **Filter the category:**
   ```
   event_category:network
   ```
   **66 hits** — all Event 5156 (permitted network connection), so the event ID could not separate them.
4. **Columns:** `encryption`, `dest_ip`, `bytes_transferred`. Reading down the table, five rows stood out
   on every column at once: encryption `SSH` (all others TLS or none), a destination IP seen nowhere else,
   and sizes of 330–910 **million** bytes against a normal 1–90 thousand.
5. **Isolate them** (filter for the odd value) → **5 hits**, then added `hostname`, `username`, `src_ip`,
   `protocol`, `port` and `message`.
6. **Odd row:** the last session's message read "Transfer complete. Session closed." followed by the
   verification value; its severity was `critical` (the other four `high`).

### Findings

| Item | Value |
|---|---|
| Host / user | `DEV-LT-11` / `j.joseph` |
| Source → destination | `192.168.20.81` → `203.0.113.77` (**external**) |
| Protocol / port | **SFTP** (encrypted with SSH) on port **2222** — SSH normally uses 22 |
| Sessions | 5 (Event 5156, `event_type:file_transfer`, all `allowed`) |
| Volume | ≈ 2.94 GB in total (333 MB – 912 MB per session) |
| Verification value | `CTF{REDACTED}` |

### Timeline (Dec 9, 2026)

| Time (IST) | Time (UTC) | Bytes |
|---|---|---|
| 06:35:00 | 01:05:00 | 556,584,094 |
| 06:38:00 | 01:08:00 | 577,927,808 |
| 06:41:00 | 01:11:00 | 560,992,748 |
| 06:44:00 | 01:14:00 | 333,563,821 |
| 06:48:00 | 01:18:00 | 912,345,678 — "Transfer complete", severity critical |

### Decoy — and the mistake I made

The same host and user also made a **legitimate** transfer: a `git push to github.com`
(`140.82.112.3`, HTTPS on 443, TLS 1.3, 48 KB). On my first attempt I took the destination IP and
protocol/port from this row while my session count and flag came from the SFTP rows — an inconsistent
answer. Fixed by reading **every** value from the same five suspicious events.

| | Suspicious sessions | Decoy |
|---|---|---|
| Protocol / port | SFTP / 2222 (non-standard) | HTTPS / 443 (standard) |
| Destination | Unknown external IP | Well-known code-hosting service |
| Size | ~2.9 GB | 48 KB |

### Analysis

Nearly 3 GB left a developer laptop for an unknown external server in 13 minutes before office hours,
over an encrypted protocol on a **non-standard port** — chosen to blend past rules that watch port 22.
This is data exfiltration.

- **MITRE ATT&CK:** T1048.002 (Exfiltration Over Asymmetric Encrypted Non-C2 Protocol), T1571 (Non-Standard Port)
- **Response:** block `203.0.113.77` at the firewall, isolate `DEV-LT-11`, interview/suspend `j.joseph`
  pending review, check what data was on the laptop, and alert on outbound SSH/SFTP to non-approved
  hosts or on any non-standard port.

### Lessons

- **Once the suspicious events are identified, every answer comes from those same events** — not from
  another row that only shares the host or user.
- When every event in a category has the same event ID, separate them with **other fields**
  (encryption, destination, size, port).
- Huge `bytes_transferred` values stand out immediately — compare against the normal range.
- Know standard ports (22 SSH, 80 HTTP, 443 HTTPS, 53 DNS) so a non-standard one is obvious.
