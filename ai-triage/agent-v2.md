# Triage agent v2: from one alert to the whole attack

v1 worked, and it taught me where an LLM breaks when you let it near alerts. It looked at one Splunk row at a time, asked the model for a verdict, and printed whatever came back. Three things went wrong in this lab, all written up in [evaluation/ai-failures.md](../evaluation/ai-failures.md):

1. Asked cold, the model said Event 4625 was a successful logon. It is a failed one.
2. It rated a spray against the DC "True Positive, Critical" and then recommended no action, because the source was a pentest box.
3. On the BloodHound alert it gave opposite verdicts on the same input across runs.

There was also a fourth problem that wasn't the model's fault. v1 triaged every alert in isolation. My Chapter 2 to 4 attack was one intrusion: a spray found jsmith's password, jsmith enumerated AD, roasted two service accounts and ran DCSync. v1 would have shown that as four unrelated alerts. No analyst works like that. The first thing you do with an alert is pivot: what else did this account do, where did it come from, has it ever done this before?

v2 is built around those lessons. The model still writes the analysis, but it works from enriched, correlated evidence, its output is checked before anything uses it, and fixed rules decide the parts that should never depend on a model's mood.

## Pipeline

```mermaid
flowchart LR
    A["Splunk detections<br/>(7 SPL searches)"] --> B["Alerts<br/>actor = account or IP"]
    B --> C["Enrichment pivots<br/>24h activity, sources,<br/>7-day baseline, logon outcomes"]
    C --> D["Correlation<br/>alerts sharing an actor<br/>become one case"]
    D --> E["Rule engine<br/>risk score + severity floor"]
    E --> F["Evidence list<br/>E1, E2, ..."]
    F --> G["Ollama<br/>JSON schema output"]
    G --> H["Validator<br/>retry on failure"]
    H --> I["Decision<br/>guardrails + review routing"]
    E --> I
    I --> J["Incident report<br/>.md + .json"]
```

## Stage by stage

### 1. Detections

Seven searches, each mapped to ATT&CK and a kill-chain stage:

| ID | Technique | Stage | What it looks for |
|---|---|---|---|
| `password_spray` | T1110.003 | 1 | one source failing against more than 3 accounts (4625) |
| `brute_force` | T1110.001 | 1 | one source failing 10+ times against one account (4625) |
| `ad_enumeration` | T1087.002 | 2 | one account enumerating 5+ security groups (4799) |
| `kerberoast_rc4` | T1558.003 | 3 | RC4 service tickets (4769, 0x17) |
| `kerberoast_fanout` | T1558.003 | 3 | one account requesting tickets for 3+ services, any cipher |
| `honey_spn` | T1558.003 | 3 | any ticket for the decoy `svc_sql_admin` |
| `dcsync` | T1003.006 | 4 | replication rights used by a non-machine account (4662) |

The fan-out and honey SPN detections come from [Chapter 4, part 2](../detections/04b-kerberoasting-advanced.md): AES roasting walks straight past the RC4 filter, so the agent also counts how many services one account touches, whatever the cipher.

DCSync depends on "Audit Directory Service Access" being on at the DC. Without it 4662 never reaches Splunk and that search returns nothing.

Every detection records its actor: the source IP for spray and brute force, the account for everything else. Victims are recorded separately and are never treated as actors.

### 2. Enrichment

For each actor the agent runs the pivots I would run by hand:

- **Account:** event counts by code over the last 24h, the source IPs it authenticated from, and the same event codes over the prior 7 days. If jsmith has never generated a 4799 before, that is new behaviour, and it goes into the evidence as such.
- **Source IP:** every account it failed against, and every account that then succeeded from the same IP. An account that fails during a spray and then logs on is a confirmed compromise, and that is the first thing I want to know in any spray investigation.

The success check skips `ANONYMOUS LOGON`. In this lab three 4624 events from Kali looked like a breach and turned out to be SMB null sessions ([case study](../triage-walkthroughs/02-false-positive-anonymous-logon.md)). That lesson is now code, and there is a test that fails if it ever regresses.

### 3. Correlation

Alerts are joined when they share an actor: an account, or a source IP. Enrichment adds two kinds of link the detections can't see on their own:

- the IPs an account authenticated from (jsmith logged on from Kali, so the spray from Kali joins jsmith's case)
- accounts sprayed successfully from an IP

Two things are kept out on purpose. Victims don't link anything, because twenty sprayed accounts are targets, not twenty attackers. And IPs marked as infrastructure in `inventory.json` (the DC, the Splunk server) don't link anything either, otherwise every account that ever touched the DC would land in one giant case.

On the lab replay data this turns five alerts into two cases: the full four-stage chain against jsmith, and an unrelated brute force from an unknown IP.

### 4. Rule engine

Before the model sees anything, a deterministic score is computed. Every point comes with its reason, and the reasons go into the report:

| Rule | Points |
|---|---|
| Highest-risk detection in the case | its base risk (45 to 100) |
| Each extra distinct technique by the same actor | +15 |
| Sprayed account then logged on | +25 |
| Privileged account involved | +15 |
| Privileged service account targeted for roasting | +10 |
| Source IP not in the inventory | +10 |
| Behaviour not seen in the 7-day baseline | +10 |
| Source is an authorized scanner | 0 |
| Honey SPN touched | score forced to 100 |
| DCSync observed | floor forced to Critical |

The scanner line is worth zero on purpose, and it says so in the report. Failure 2 happened because the model treated "pentest box" as a reason to stand down. Here, authorization neither adds nor subtracts. You respond first and verify second.

The score maps to a severity floor: 85+ Critical, 65+ High, 40+ Medium.

### 5. Evidence

The case becomes a numbered list: detection facts, enrichment facts, baseline facts, correlation links and rule factors. Event codes are translated from a fixed table before they get there, so the model never has to remember what 4625 means (failure 1). Every log-derived value is cut to one bounded line, because account and service names are attacker-controlled and could carry instructions to the model.

### 6. The model

The model gets a system prompt with eleven numbered rules and the evidence list, and has to answer in a JSON schema passed to Ollama's `format` field. It must return a verdict, a confidence from 0 to 1, a severity, a summary, a time-ordered narrative, reasoning, the evidence IDs it relied on, techniques, containment, investigation and escalation steps, and open questions for the analyst.

With `--votes 3` the case is analysed three times with some sampling. If the verdicts don't all agree, the case goes to a human. That is the answer to failure 3: a model that can flip on identical input should not be the only judge.

### 7. Validation

Nothing from the model is used before it is checked:

| Check | On failure |
|---|---|
| Valid JSON with every required field | re-ask with the exact errors |
| Verdict and severity from the allowed lists | re-ask |
| At least one real evidence ID cited | re-ask |
| Cited IDs that don't exist | removed, logged as hallucination, case flagged |
| Techniques that weren't observed in the case | removed and logged |
| True Positive with "None" as containment or escalation | re-ask (failure 2, caught mechanically) |
| Confidence given as 85 instead of 0.85 | rescaled and logged |

After two failed re-asks the model output is dropped, and the rule engine's verdict stands.

### 8. Decision

The model writes the analysis, and these rules override it where they have to:

- Severity can go up from the floor, never down.
- If the model says False Positive or Benign on a case the rules score 65 or more, the verdict becomes Needs Human Review. A model alone never closes a high-risk case.
- A honey SPN hit is always a True Positive. Decoys have no legitimate use.
- Confidence under 0.6, split votes, invented evidence or a failed model all send the case to a human, with the reason written at the top of the report.

DCSync is deliberately not forced to True Positive. Entra ID Connect sync accounts replicate as part of their normal job, so a model calling one benign could be right. It just isn't allowed to close the case on its own say-so.

### 9. Report

Each case gets a Markdown report and a JSON record. The Markdown has the verdict table, why it needs review (if it does), the narrative, the attack chain table, why the alerts were joined, the response split into hand-written playbook steps and AI suggestions, hardening, open questions, ready-to-run Splunk searches for the next pivots, the risk factors, every evidence item, and a guardrail log of everything the validator changed. The JSON carries the same data for anything downstream.

The playbook steps don't depend on the model. If Ollama is down, the analyst still gets correct containment, investigation and escalation steps for every technique in the case.

## Testing

41 tests, all offline:

- normalization, SPL quoting against injection, prompt sanitizing
- correlation: the full chain becomes one case, unrelated actors stay apart, infrastructure IPs don't link, ANONYMOUS LOGON is not a compromise
- scoring: the chain scores Critical, the scanner flag adds nothing, a honey hit forces 100
- validation: hallucinated evidence, "no action" True Positives, invented techniques, garbage output
- the model layer: retries feed errors back, Ollama being down falls back to rules, a model calling a Critical case a False Positive gets overruled, split votes and low confidence route to a human
- the real HTTP clients against local fake Splunk and Ollama servers
- the CLI end to end on the replay data

To check the tests actually guard something, I broke three of the guardrails on purpose (removed the severity floor, counted ANONYMOUS LOGON as a real success, let "None" through as containment). Each one made its test fail.

## What's proven and what isn't yet

Proven on live data: I ran the full attack chain from Kali and triaged it against my own Splunk with the local model. The agent correlated password spraying, Kerberoasting, and DCSync into one Critical case and wrote the incident report. The write-up, including a detection that missed at first and how I fixed it, is in [live-validation.md](live-validation.md).

Proven under test: the whole pipeline runs end to end on the replay data, and the logic behaves as described across the test suite.

The committed replay fixtures are synthetic. They copy the field names and the attack chain from that live run so anyone can replay the behavior without my lab, but they are not the recording itself.

## Limitations

- Correlation trusts IPs. A shared jump host or NAT address that isn't marked as infrastructure would merge unrelated people into one case.
- The thresholds (3 accounts, 5 groups, 3 services) suit a lab. A real environment would tune them against its own baseline.
- Searches run one after another as `oneshot` jobs. At volume they would be scheduled, bounded searches feeding a queue.
- The inventory is a hand-written JSON file. A real SOC would pull it from a CMDB and the identity system.
- The 3B model is slow on long cases and still the weakest part of the pipeline. Everything above is built on the assumption that it will sometimes be wrong.
