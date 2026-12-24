# AI Triage

This folder is the part of the pipeline that takes Splunk detections and turns them into an analyst's verdict, using a free, open-weight LLM running locally through Ollama.

There are two generations here. I kept v1 because the failures I hit with it are the reason v2 looks the way it does.

| | v1 (`triage_live.py`) | v2 (`triage_agent.py` + `socagent/`) |
|---|---|---|
| Unit of work | one alert | one case: every alert from the same actor, in kill-chain order |
| Context | the alert row | alert + 24h activity pivots + 7-day baseline + asset and identity inventory |
| Output | free text | JSON checked against a schema, then a Markdown incident report |
| Trust in the model | prompt rules only | prompt rules + validator + rule-based severity floor + human-review routing |
| Without Ollama | fails | rule engine still produces the verdict and the playbook |
| Without Splunk | fails | replay mode runs on recorded results |
| Tests | none | 35 offline tests |

The full design, and the reasoning behind every guardrail, is in [agent-v2.md](agent-v2.md). A sample report produced from the replay data is in [examples/CASE-SAMPLE-01.md](examples/CASE-SAMPLE-01.md).

## Files

| Path | What it is |
|---|---|
| `triage.py` | v1 standalone demo: one hardcoded alert, used to check the Ollama setup |
| `triage_live.py` | v1 live bridge: Splunk REST API to one prompt per alert |
| `code-explained.md` | v1 walked through line by line |
| `triage_agent.py` | v2 entry point |
| `socagent/` | v2 package: detections, enrichment, correlation, scoring, LLM layer, validation, reports |
| `inventory.json` | assets and identities the agent treats as ground truth (lab values, edit for your own) |
| `fixtures/lab-replay/` | synthetic Splunk results shaped like my lab, for offline runs and tests |
| `tests/` | the test suite |
| `agent-v2.md` | design write-up |

## Running v2

No packages to install. It is standard-library Python (3.7 or newer).

```bash
cd ai-triage

# 1. Offline, no Splunk and no model: proves the pipeline end to end
python3 triage_agent.py --replay fixtures/lab-replay --no-llm

# 2. Offline data, real model
ollama pull llama3.2:3b
python3 triage_agent.py --replay fixtures/lab-replay

# 3. Live
export SPLUNK_URL='https://YOUR_SPLUNK_IP:8089'
export SPLUNK_PASS='your-splunk-password'
python3 triage_agent.py --check        # tests Splunk and Ollama, then exits
python3 triage_agent.py                # runs every detection
python3 triage_agent.py --votes 3      # analyses each case three times; a split vote goes to a human
python3 triage_agent.py --record fixtures/my-run   # live run, saved so it can be replayed later
```

| Flag | What it does |
|---|---|
| `--replay DIR` | read recorded results instead of querying Splunk |
| `--record DIR` | query Splunk and save every result for replay |
| `--no-llm` | rule engine only |
| `--votes N` | run the model N times per case and compare verdicts |
| `--only ID ...` | run only some detections (`--list` shows them) |
| `--lookback -4h` | change the detection window |
| `--model NAME` | use a different Ollama model |
| `--json` | print every case as JSON as well |

Reports land in `reports/` as one `.md` and one `.json` per case. That folder is gitignored because a real run contains real lab data.

## Tests

```bash
cd ai-triage
python3 -m unittest discover -s tests -v
```

They need neither Splunk nor Ollama. The model is replaced by a scripted fake for the logic tests, and the HTTP clients are tested against small local fake servers.

## Why `llama3.2:3b`

The lab runs on a MacBook Air. The 3B model fits and answers quickly, and part of the point of this project is to show what happens at the small end, where the model's mistakes are easy to see. v2 is built so that a mistake by the model cannot close a dangerous case on its own. A larger model (`--model llama3.1:8b`) reasons better and drops straight in.

## Security notes

- The Splunk password only ever comes from the environment.
- TLS verification is off for the lab's self-signed certificate, and the agent warns about it on every run. Set `SPLUNK_CA_BUNDLE` to a CA file to verify.
- Account names, service names and group names in Windows logs are chosen by whoever creates them, which can be an attacker. v2 quotes them before they go into SPL and strips them to a single bounded line before they go into the prompt, and the prompt tells the model to treat them as data.
