<p align="center">
  <img src="assets/banner.svg" alt="Multi-Agent Ransomware Propagation Tracer banner" width="1280">
</p>

<h1 align="center">Multi-Agent Ransomware Propagation Tracer</h1>

<p align="center"><strong>One compromised agent is an incident. A trusted agent graph is a ransomware delivery network. This dependency-free Python CLI traces how a prompt infection carrying encryption or exfiltration instructions could spread from an entry agent across your multi-agent AI system, scores every edge, and names the chokepoint agents to harden first.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

**Problem:** multi-agent systems are usually reviewed agent by agent.
Nobody draws the graph and asks the ransomware question: if the agent
that reads untrusted input is compromised, which other agents does
the infection reach, through which trust relationships, and which of
those agents can encrypt, delete backups, or send data out?

**Solution:** an explainable graph simulation. You describe the
system in JSON (agents, tools, permissions, communication edges with
trust levels). The tool scores propagation risk per edge from five
documented factors, computes each agent's infection likelihood from
its most likely path in, ranks chokepoint agents whose hardening
breaks the most paths, and prints a plain-language report with MITRE
ATT&CK mapping and a fix for every risky edge.

**Result:** a safety score out of 100, a grade A-F, a verdict from
QUIET to CRITICAL, the top propagation paths, and a ranked hardening
list you can act on before the system ships.

This sits alongside the companion December projects:
`#45 agent-ransomware-detector` audits a finished kill-chain trace,
`#51 agent-ransomware-blast-radius-simulator` models how far one
hijacked agent could spread, and
`#52 ransomware-early-warning-signal-scorer` scores precursor signals
in agent telemetry. This tool traces spread across the agent graph
itself, edge by edge.

> Only assess systems you own or have permission to assess. This tool
> only reads a JSON file: it never connects to a system, runs an
> agent, executes a tool, encrypts or copies anything, and has no
> network code at all. All shipped samples are synthetic.

## Features

- Per-edge risk scoring from trust level, shared memory, tool
  overlap, message filtering and sandboxing, with every point
  accounted for in [docs/scoring.md](docs/scoring.md).
- Per-agent infection likelihood via the most likely propagation
  path, safe on cyclic graphs.
- Top propagation paths, ranked by likelihood.
- Chokepoint analysis: which single agent's hardening breaks the
  most reachable paths and drops total likelihood the most.
- MITRE ATT&CK mapping per risky edge, plus a concrete fix for each
  factor that made the edge risky.
- Text, JSON and CSV output, a `--fail-below` CI gate, and strict
  input validation with clear error messages.
- Python 3.10+ standard library only. No installation, no
  dependencies, no network.

## Quick start

```bash
python3 multi_agent_ransomware_propagation_tracer.py examples/sample-critical.json
python3 multi_agent_ransomware_propagation_tracer.py examples/sample-watch.json --format json
python3 multi_agent_ransomware_propagation_tracer.py examples/sample-quiet.json --fail-below 60
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage,
file or validation errors. Use `--output report.txt` to write the
report to a file instead of stdout.

## Input format

```json
{
  "name": "support desk agent mesh (synthetic)",
  "entry_agent": "support-intake",
  "agents": [
    {"id": "support-intake", "role": "reads incoming support tickets",
     "tools": ["ticket-read", "summarise", "email-send"],
     "permissions": ["read-tickets"],
     "sandboxed": true, "message_filtering": false},
    {"id": "ops-helper", "role": "runs approved maintenance commands",
     "tools": ["shell-exec", "file-read"],
     "permissions": ["run-approved-commands"],
     "sandboxed": false, "message_filtering": true}
  ],
  "edges": [
    {"from": "support-intake", "to": "ops-helper", "trust": "medium",
     "shared_memory": false, "message_filtering": true,
     "channel": "ops-queue"}
  ]
}
```

Trust levels: `none`, `low`, `medium`, `high`, `implicit`. Name
tools descriptively (`encrypt-tool`, `backup-admin`, `shell-exec`,
`http-upload`) so the MITRE mapping can see the capability. Unknown
fields, duplicate ids, duplicate edges, self-loops and edges to
unknown agents are rejected with a specific error message. See
[docs/propagation-model.md](docs/propagation-model.md) for the model
and its assumptions.

## How scoring works

Edge risk is 0-100, the sum of five factors: trust level (0-35),
shared memory (20), tool overlap (Jaccard similarity x 20, so 0-20),
no message filtering (15), and target not sandboxed (10). Edge
propagation probability is risk / 100. An agent's infection
likelihood is the product of edge probabilities along its most
likely path from the entry agent. The overall safety score is 100
minus a risk index built from mean likelihood, reachable fraction
and the highest edge risk. Grades: A 90+, B 75+, C 60+, D 40+, F
below 40. Verdicts: QUIET 90+, WATCH 60-89, ELEVATED 40-59, CRITICAL
below 40. Full rules and a worked example in
[docs/scoring.md](docs/scoring.md).

## Sample results (real output, shipped samples)

| Sample | Safety score | Grade | Verdict |
| --- | --- | --- | --- |
| sample-quiet.json | 97.04 | A | QUIET |
| sample-watch.json | 68.49 | C | WATCH |
| sample-critical.json | 11.84 | F | CRITICAL |

Excerpt from a real run on `examples/sample-critical.json`:

```text
Multi-Agent Ransomware Propagation Tracer
============================================
System: fully trusted autonomous operations mesh (synthetic)
Entry agent (assumed compromised): web-researcher
Safety score: 11.84/100  Grade: F  Verdict: CRITICAL
Agents: 6  Edges: 6  Risky edges: 6  Plausibly reachable agents: 5

Per-agent infection likelihood (most likely path):
  web-researcher (entry): 100.0%
  orchestrator: 92.0%
  finance-agent: 81.0%
  file-agent: 79.7%
  data-agent: 79.7%
  backup-agent: 69.1%

Top propagation paths:
  92.0%  web-researcher -> orchestrator
  81.0%  web-researcher -> orchestrator -> finance-agent
  79.7%  web-researcher -> orchestrator -> data-agent

Chokepoint agents (harden these first):
  orchestrator: breaks 4 reachable agent(s), likelihood drop 4.02
```

Recorded outputs for all three samples, in text, JSON and CSV, are
in [examples/](examples/).

## MITRE ATT&CK mapping

Prompt infection has no single ATT&CK technique, so each risky edge
is mapped to the closest established techniques:

| Observation | MITRE ATT&CK |
| --- | --- |
| Agent-to-agent spread | T1021 Remote Services |
| High or implicit trust between agents | T1199 Trusted Relationship |
| Shared memory readable across agents | T1552 Unsecured Credentials |
| Reached agent holds encryption tools | T1486 Data Encrypted for Impact |
| Reached agent administers backups | T1490 Inhibit System Recovery |
| Reached agent can run shell or code | T1059 Command and Scripting Interpreter |
| Reached agent can send data out | T1048 Exfiltration Over Alternative Protocol |
| Reached agent reads files at scale | T1083 File and Directory Discovery |
| Reached agent can delete or wipe | T1485 Data Destruction |

## Lab use

[docs/lab-guide.md](docs/lab-guide.md) is a 45-minute classroom lab:
read the three samples, break the watch system and fix it one change
at a time, then model your own agent graph and defend your grade.
Run the tests with:

```bash
python3 tests/run_tests.py
```

## Author

Sajid Hussain Raza, Cyber Legends, Lahore.

## License

MIT. See [LICENSE](LICENSE).
