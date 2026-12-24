"""socagent - correlated, guard-railed AI triage for the AI-Augmented SOC lab.

Pipeline:
    Splunk detections -> enrichment pivots -> correlation into cases
    -> deterministic risk scoring -> grounded LLM analysis
    -> validation and guardrails -> incident reports

Standard library only. Runs live against Splunk + Ollama, or offline
against recorded Splunk results (replay mode).
"""

__version__ = "2.0.0"
