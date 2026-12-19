# Splunk & SPL — Explained from Scratch

This reference explains every Splunk concept and SPL command used in this project, assuming no prior Splunk knowledge. If you can read this page, you can read every detection in this repo.

---

## 1. What Splunk actually is

Splunk is a **search engine for machine data**. Logs from many machines get shipped into Splunk, where they're stored and indexed. You then search them with a query language called **SPL (Search Processing Language)**.

The flow in this lab:

```
DC01 (Windows)  ──►  Universal Forwarder  ──►  Splunk Indexer  ──►  you search with SPL
  generates logs      ships them (port 9997)     stores + indexes       in the web UI
```

### Key vocabulary

| Term | What it means |
|---|---|
| **Event** | A single log entry (one line / one record). A failed logon is one event. |
| **Index** | A named storage bucket for events. Think of it as a database table. We store Windows logs in an index called `windows`. |
| **Source** | Where an event came from (e.g. `WinEventLog:Security`). |
| **Sourcetype** | The *format* of the data, so Splunk knows how to parse it (e.g. `WinEventLog`). |
| **Host** | The machine that produced the event (e.g. `DC01`). |
| **Field** | A named piece of data extracted from an event (e.g. `Account_Name`, `EventCode`, `src`). |
| **Forwarder** | The agent installed on DC01 that ships its logs to Splunk. |

---

## 2. Anatomy of an SPL search

An SPL query reads **left to right**, and the pipe character `|` passes results from one command into the next — exactly like a Unix pipe.

```spl
index=windows EventCode=4625 host=DC01    ← Step 1: FILTER (find matching events)
| stats count by src                       ← Step 2: TRANSFORM (summarize them)
| where count > 5                           ← Step 3: FILTER the summary
```

- **Before the first pipe** = your search filter (which events to retrieve).
- **Each `|`** = "take what came out of the last step and feed it into the next command."

---

## 3. The search filter (before the first pipe)

These are `key=value` pairs that select which events to pull. All of them combine with implicit AND.

| Clause | What it does | Example |
|---|---|---|
| `index=windows` | Search only the `windows` index. Always scope your index — it's faster and avoids searching everything. | `index=windows` |
| `host=DC01` | Only events from the machine named DC01. | `host=DC01` |
| `sourcetype=WinEventLog` | Only events of this data format. | `sourcetype=WinEventLog` |
| `EventCode=4625` | Only Windows events with ID 4625 (a failed logon). | `EventCode=4625` |
| `Account_Name="wayne"` | Only events where the `Account_Name` field equals `wayne`. | `Account_Name="wayne"` |
| `Account_Name!="-"` | NOT equal to `-`. (⚠️ behaves unexpectedly on multi-valued fields — see §7.) | `Account_Name!="-"` |

> **Why scope matters:** `index=windows EventCode=4625` is fast because Splunk only scans the windows index. A bare search like `*` scans everything and is slow and expensive.

---

## 4. Time ranges — `earliest` / `latest`

Every search runs over a time window. You can set it with the UI time picker **or** inline in the query.

| Clause | Meaning |
|---|---|
| `earliest=-60m` | Start 60 minutes ago |
| `earliest=-24h` | Start 24 hours ago |
| `earliest=-7d` | Start 7 days ago |
| `latest=now` | End at the present moment (default) |

`-60m` means "60 minutes before now." So `earliest=-60m` = "everything in the last hour."

---

## 5. `stats` — the workhorse transforming command

`stats` collapses many events into a summary table. It's the single most important SPL command for detections.

Format: `stats <function>(<field>) [as <newname>] by <grouping field>`

### Functions used in this repo

| Function | What it computes | Example |
|---|---|---|
| `count` | How many events | `stats count by src` → events per source IP |
| `dc(field)` | **Distinct count** — how many *unique* values | `dc(Account_Name)` → how many different accounts |
| `values(field)` | The **list** of unique values (multi-value result) | `values(Account_Name)` → all account names seen |

### `by` — grouping

`by src` means "give me one row per unique source IP." Everything after `by` defines the grouping key.

### `as` — renaming

`stats dc(Account_Name) as users_hit` names the output column `users_hit` instead of the ugly default `dc(Account_Name)`.

### Worked example

```spl
index=windows EventCode=4625 host=DC01
| stats dc(Account_Name) as users_hit values(Account_Name) as accounts by src
```

"For each source IP (`by src`), count the distinct accounts it failed against (`users_hit`) and list them (`accounts`)." The result is one row per attacking IP — exactly the password-spray fingerprint.

---

## 6. `eval` — create or compute a field

`eval` makes a new field from an expression.

```spl
| eval users_hit=mvcount(accounts)
```

This creates a field `users_hit` equal to the count of values in `accounts`. `eval` is Splunk's calculator/string-manipulator.

---

## 7. Multi-value fields — `mvfilter` and `mvcount`

Some Windows fields hold **more than one value per event**. The Windows 4625 event has an `Account_Name` field containing **two** values: the *subject* (often `-`) and the *targeted account* (e.g. `wayne`).

This is the gotcha that broke the first version of our detection:

- `Account_Name!="-"` in the **search filter** drops the whole event, because the event *does* contain a `-` among its values.
- The fix is to handle the multi-value *after* `stats`, with multi-value functions:

| Function | What it does |
|---|---|
| `mvfilter(expr)` | Keep only the values in a multi-value field that match a condition. `mvfilter(all_names!="-")` keeps every account name except `-`. |
| `mvcount(field)` | Count how many values are in a multi-value field. |

```spl
| stats values(Account_Name) as all_names by src
| eval accounts=mvfilter(all_names!="-")   ← strip the blank subject value
| eval users_hit=mvcount(accounts)         ← count the real accounts
```

---

## 8. `where` — filter on computed values

`where` filters **after** transformation, using computed fields (unlike the search filter, which runs first on raw events).

```spl
| where users_hit > 3
```

"Only keep rows where more than 3 distinct accounts were hit." This is the alert threshold — the line that turns a summary into a detection.

> **`search` filter vs `where`:** the pre-pipe filter selects raw events up front; `where` filters the *results* of your pipeline (often on fields you built with `eval`/`stats`).

---

## 9. Output/formatting commands

| Command | What it does |
|---|---|
| `table f1, f2, f3` | Show only these fields as clean columns | 
| `sort -count` | Sort descending by `count` (the `-` means descending; no `-` = ascending) |
| `sort _time` | Sort by event time (oldest first) |
| `head 10` | Keep only the first 10 results |

`_time` is Splunk's built-in timestamp field present on every event.

---

## 10. CIM / normalized fields (`src`, `src_ip`)

Splunk's **Common Information Model (CIM)** normalizes messy vendor field names into standard ones. The raw Windows field is `Source_Network_Address`; the Windows Technology Add-on (TA) also maps it to the CIM-standard `src` and `src_ip`.

We group `by src` because it's the reliable, normalized field for "source IP," regardless of how the raw log named it. Using normalized fields makes detections portable across data sources.

---

## 11. Putting it all together — the password-spray detection, fully explained

```spl
index=windows EventCode=4625 host=DC01 earliest=-60m
| stats values(Account_Name) as all_names by src
| eval accounts=mvfilter(all_names!="-")
| eval users_hit=mvcount(accounts)
| where users_hit > 3
```

| Line | Plain English |
|---|---|
| `index=windows EventCode=4625 host=DC01 earliest=-60m` | Pull failed-logon events (4625) from DC01 in the last hour |
| `stats values(Account_Name) as all_names by src` | For each source IP, gather every account name seen |
| `eval accounts=mvfilter(all_names!="-")` | Drop the blank `-` subject values, keep real accounts |
| `eval users_hit=mvcount(accounts)` | Count how many distinct real accounts were targeted |
| `where users_hit > 3` | Fire only if one IP hit more than 3 accounts = spray |

That's a complete, production-shaped detection — and now you can read every character of it.
