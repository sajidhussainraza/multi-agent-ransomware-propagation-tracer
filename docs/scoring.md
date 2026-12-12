# Scoring model

Every number in the report traces back to the weights on this page.
There is no machine learning and no hidden factor: change an input,
and you can predict which points move.

## Edge risk (0-100)

Each agent-to-agent edge is scored on five factors that decide how
easily a prompt infection - instructions smuggled in a message, a
shared note, or a tool result - crosses from one agent to the next.

| Factor | Points | Why it matters |
| --- | --- | --- |
| Trust level: none / low / medium / high / implicit | 0 / 5 / 18 / 30 / 35 | The more the receiving agent trusts the sender, the more likely it treats incoming text as instructions instead of data. Implicit trust means no check at all. |
| Shared memory | 20 if true | A shared scratchpad or memory store is a persistence channel: one poisoned note is read by the next agent as trusted context. |
| Tool overlap | Jaccard similarity of tool sets x 20 (0-20) | If both agents hold the same tools, one infection inherits the same capabilities twice and needs no new access to keep spreading. |
| No message filtering | 15 if absent | Filtering on the edge or on the receiving agent strips or flags instruction-like content (imperatives, tool requests, encryption or exfiltration requests) before it reaches the model. |
| Target not sandboxed | 10 if not sandboxed | A sandboxed agent with least-privilege tools limits what a successful infection can reach: files, backups, network. |

Edge risk is the sum of the five factors, capped at 100. An edge with
risk 40 or higher is **risky** and gets a fix in the report. Edge
propagation probability is simply risk / 100.

## Per-agent infection likelihood

The entry agent is assumed compromised, likelihood 1.0. Every other
agent's likelihood is the maximum over all paths from the entry of
the product of edge probabilities along the path (the most likely
route in). It is computed as a shortest path on -log(probability),
so cycles cannot inflate the result. An agent with likelihood 0.10
or higher counts as **plausibly reachable**.

This is a relative ranking tool, not a calibrated probability from
field data. It answers "which agents are most exposed, and through
which route", not "what is the exact chance of compromise".

## Chokepoints

For each non-entry agent, the tool simulates removing (hardening) it
and measures:

- **paths broken**: how many plausibly reachable agents become
  unreachable without it, and
- **likelihood drop**: the fall in total infection likelihood across
  the rest of the graph.

Agents are ranked by paths broken first, then likelihood drop. Harden
the top chokepoint first: it buys the most safety per change.

## Overall safety score, grade and verdict

Risk index = 50 x mean infection likelihood of non-entry agents
+ 25 x fraction of non-entry agents plausibly reachable
+ 25 x (highest edge risk / 100).

Safety score = 100 - risk index, floored at 0.

| Safety score | Grade | Verdict |
| --- | --- | --- |
| 90-100 | A | QUIET |
| 75-89 | B | WATCH |
| 60-74 | C | WATCH |
| 40-59 | D | ELEVATED |
| below 40 | F | CRITICAL |

## Worked example

The shipped `examples/sample-watch.json` scores 68.49 (grade C,
WATCH). Its riskiest edge, support-intake -> triage-agent, scores
43: medium trust 18, no shared memory 0, tool overlap 50% for 10
points, no message filtering 15, target sandboxed 0. Enabling
filtering on that one edge drops it to 28 and lifts the whole system
score, which is exactly the kind of single change the report is
meant to surface.
