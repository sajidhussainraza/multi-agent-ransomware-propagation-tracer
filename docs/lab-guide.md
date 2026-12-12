# Lab guide: trace a ransomware prompt infection (45 minutes)

For cybersecurity and AI security classes. Students need Python 3.10+
and this repository. No network, no API keys, nothing is executed
against a real system: every sample is synthetic.

## Setup (5 minutes)

```bash
python3 multi_agent_ransomware_propagation_tracer.py --help
python3 tests/run_tests.py
```

## Part 1: read the three systems (10 minutes)

Run each shipped sample and record score, grade and verdict:

```bash
python3 multi_agent_ransomware_propagation_tracer.py examples/sample-quiet.json
python3 multi_agent_ransomware_propagation_tracer.py examples/sample-watch.json
python3 multi_agent_ransomware_propagation_tracer.py examples/sample-critical.json
```

Questions: which single design choice separates quiet from critical?
In the critical system, which agent is the chokepoint, and what
happens to the backup agent's likelihood if it is hardened?

## Part 2: break the watch system, then fix it (15 minutes)

Copy `examples/sample-watch.json` to `my-watch.json`. First make it
worse: set every trust level to `implicit`, turn shared memory on,
and remove sandboxing. Re-run and note the new grade.

Then fix it one change at a time, re-running after each change and
recording the safety score:

1. Enable message filtering on the riskiest edge.
2. Sandbox the ops-helper.
3. Drop the support-intake -> triage-agent trust to `low`.
4. Remove `email-send` from the triage-agent.

Which single fix bought the most points? Does the report's fix list
agree with your ranking?

## Part 3: model your own system (15 minutes)

Describe a multi-agent system you know or can invent (a coding
assistant crew, a support desk, a research pipeline) in JSON: at
least four agents, honest tools, honest trust levels. Pick the agent
most exposed to untrusted input as the entry agent.

Run the tracer in JSON format and answer in writing:

- What is your grade, and which edge is riskiest? Show its five
  factor points from [scoring.md](scoring.md).
- Which agent is your chokepoint, and what is the cheapest hardening
  step for it?
- Which MITRE ATT&CK technique does your most exposed agent enable,
  and which tool gives it that capability?
- Add `--fail-below 60` to your command. What exit code do you get,
  and where would that gate sit in a real CI pipeline?

## Wrap-up

The lesson is architectural: ransomware spread in agent systems is
decided by trust, shared memory, duplicated tools, filtering and
sandboxing, long before any model sees a malicious prompt. Design
the graph so the infection has nowhere to go.
