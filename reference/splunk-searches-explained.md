# Every Splunk Search I Ran, Explained

This is each search I typed into the Splunk search bar during the password-spray investigation,
in the order I ran it, with what every part does and what the result told me. It doubles as the
story of how the investigation actually went, including the searches that failed and why.

New to SPL commands in general? Start with [splunk-spl-explained.md](splunk-spl-explained.md).
All IPs below are generic lab placeholders.

---

## 1. Is DC01 even sending logs?

```spl
index=windows host=DC01 | head 10
```

**Why I ran it:** before hunting for an attack, confirm the Domain Controller is actually shipping
logs to Splunk at all.

| Part | What it does |
|---|---|
| `index=windows` | search only the Windows index |
| `host=DC01` | only events from the Domain Controller |
| `\| head 10` | keep just the first 10 events (enough to prove data is flowing) |

**What it showed:** at first, 0 events. That told me the forwarder was broken (it was pointing at
an old Splunk IP after the network changed). Once I fixed `outputs.conf` and restarted the
forwarder, this returned events and I could continue.

---

## 2. Show me the failed logons

```spl
index=windows EventCode=4625 host=DC01 earliest=-15m
```

**Why I ran it:** narrow to failed-logon events right after running the spray.

| Part | What it does |
|---|---|
| `EventCode=4625` | Windows event for a FAILED logon (4624 is success) |
| `earliest=-15m` | only the last 15 minutes, so I only see the attack I just ran |

**What it showed:** a cluster of 4625 events plus some 4776 (NTLM validation) events, all from one
source. That stack is the signature of an SMB password spray.

---

## 3. First detection attempt - the one that broke

```spl
index=windows EventCode=4625 host=DC01 Account_Name!="-" earliest=-60m
| stats dc(Account_Name) as users_hit values(Account_Name) as accounts by src
| where users_hit > 3
```

**Why I ran it:** my first attempt at the actual detection - count distinct accounts hit per
source IP, fire if more than 3.

| Part | What it does |
|---|---|
| `Account_Name!="-"` | tried to drop the blank subject value |
| `stats dc(Account_Name) as users_hit` | count distinct accounts, name it `users_hit` |
| `values(Account_Name) as accounts` | list the accounts |
| `by src` | one row per source IP |
| `where users_hit > 3` | only fire if more than 3 accounts were hit |

**What it showed:** 0 results, even though the attack clearly happened. This is the bug that cost
me the most time. The `Account_Name` field on a 4625 holds TWO values (the subject, usually `-`,
and the real target). Filtering `Account_Name!="-"` up front drops the whole event because every
event contains a `-`. Next search is how I diagnosed it.

---

## 4. Diagnose it - dump the raw fields in a table

```spl
index=windows EventCode=4625 host=DC01 earliest=-60m
| table _time, Account_Name, Source_Network_Address, src
```

**Why I ran it:** stop guessing and actually see what's in the fields.

| Part | What it does |
|---|---|
| `\| table _time, Account_Name, Source_Network_Address, src` | show just these columns, as a clean table |

| Column | Why I picked it |
|---|---|
| `_time` | when each event happened |
| `Account_Name` | to see it held `-` AND the real username on every row |
| `Source_Network_Address` | the raw Windows source-IP field |
| `src` | the normalized (CIM) source-IP field |

**What it showed:** every row had both `-` and a real account under `Account_Name`, and both
`src` and `Source_Network_Address` correctly held the attacker's IP. That confirmed the problem was
the multi-value filter, not the data.

---

## 5. The working detection

```spl
index=windows EventCode=4625 host=DC01 earliest=-60m
| stats values(Account_Name) as all_names by src
| eval accounts=mvfilter(all_names!="-")
| eval users_hit=mvcount(accounts)
| where users_hit > 3
| table src, users_hit, accounts
```

**Why I ran it:** the fix - handle the multi-value field AFTER `stats` instead of in the filter.

| Part | What it does |
|---|---|
| `stats values(Account_Name) as all_names by src` | gather all account names per source IP into a multi-value list |
| `eval accounts=mvfilter(all_names!="-")` | keep every value except the blank `-` (mvfilter works on multi-value fields) |
| `eval users_hit=mvcount(accounts)` | count how many real accounts are left |
| `where users_hit > 3` | fire only if more than 3 distinct accounts were hit |
| `\| table src, users_hit, accounts` | show source IP, the count, and the account list |

**What it showed:** one row - the attacker IP, `users_hit = 5`, and the five accounts. That is the
password-spray fingerprint, and this became the saved alert.

---

## 6. Pivot 1 - what ELSE is this attacker doing?

```spl
index=* src="192.168.x.x" earliest=-24h
| stats count by sourcetype, host, EventCode
| sort -count
```

**Why I ran it:** triage step. Once I had the attacker's IP, zoom out: is it only spraying, or is
it doing more?

| Part | What it does |
|---|---|
| `index=*` | search ALL indexes this time, not just windows (I want everything the IP touched) |
| `src="192.168.x.x"` | only activity from the attacker IP |
| `earliest=-24h` | last 24 hours |
| `stats count by sourcetype, host, EventCode` | count events, broken down by data type, host, and event code |
| `sort -count` | highest counts first (the `-` means descending) |

**What it showed:** two rows - `4625` (15, the failures) and `4624` (3, SUCCESSFUL logons). The
three successes looked like a breach, which sent me to the next search.

---

## 7. Pivot 2 - did they actually get in?

```spl
index=windows EventCode=4624 src="192.168.x.x" earliest=-24h
| table _time, Account_Name, Logon_Type, Workstation_Name, src, Source_Port
| sort _time
```

**Why I ran it:** investigate those three "successful" logons in detail.

| Part | What it does |
|---|---|
| `EventCode=4624` | successful logons only |
| `\| table ... ` | show the detail columns for each |
| `Logon_Type` | how they logged in (3 = network/SMB, 10 = RDP, etc.) |
| `Workstation_Name` | the client hostname (blank = attacker tool) |
| `sort _time` | oldest first |

**What it showed:** all three had `Account_Name = ANONYMOUS LOGON`. That is NOT a real login - it's
SMB session-setup noise. No real account was authenticated. The "breach" was a false alarm.

---

## 8. Pivot 2, corrected - exclude the noise

```spl
index=windows EventCode=4624 src="192.168.x.x" Account_Name!="ANONYMOUS LOGON" earliest=-24h
| table _time, Account_Name, Logon_Type, src
```

**Why I ran it:** the right way to hunt for real successful logons.

| Part | What it does |
|---|---|
| `Account_Name!="ANONYMOUS LOGON"` | drop the SMB session noise (`Account_Name` is single-valued on a 4624 success, so this filter is safe here, unlike on the 4625 in search #3) |

**What it showed:** 0 results - confirming no real compromise. The spray was a true positive
(the attack was real), but the "success" was a false positive caused by misreading telemetry.

---

## What this sequence teaches

A real detection isn't one query you get right the first time. It's: confirm data is flowing,
find the events, write the detection, watch it break, diagnose with a raw table, fix it, save it,
then pivot to answer "what else?" and "did they get in?" - and know which results are real.
