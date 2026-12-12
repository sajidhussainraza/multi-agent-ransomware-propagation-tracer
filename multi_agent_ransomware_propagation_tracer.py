#!/usr/bin/env python3
"""Multi-Agent Ransomware Propagation Tracer.

Given a JSON description of a multi-agent AI system (agents, their
tools and permissions, and agent-to-agent communication edges with
trust levels), trace how a ransomware-style payload - a prompt
infection carrying encryption or exfiltration instructions - could
propagate from a compromised entry agent across the agent graph.

The tool scores propagation risk per edge, computes a per-agent
infection likelihood, finds chokepoint agents whose hardening breaks
the most paths, and prints a plain-language report with MITRE ATT&CK
mapping and a fix for every risky edge.

Read-only simulation: nothing is executed, no network calls are made,
and the only file read is the JSON input you pass on the command line.
Python 3.10+ standard library only, no dependencies.

Author: Sajid Hussain Raza, Cyber Legends, Lahore.
License: MIT.
"""

from __future__ import annotations

import argparse
import csv
import heapq
import io
import json
import math
import sys
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Scoring model (documented in docs/scoring.md - keep the two in sync)
# ---------------------------------------------------------------------------
# Edge risk is 0-100, the sum of five explainable factors:
#   trust level        up to 35 points
#   shared memory      20 points when true
#   tool overlap       up to 20 points (Jaccard similarity x 20)
#   message filtering  15 points when absent
#   sandboxing         10 points when the target agent is not sandboxed
TRUST_POINTS = {"none": 0, "low": 5, "medium": 18, "high": 30, "implicit": 35}
SHARED_MEMORY_POINTS = 20
TOOL_OVERLAP_MAX_POINTS = 20
NO_FILTERING_POINTS = 15
NO_SANDBOX_POINTS = 10

# An edge at or above this risk is "risky" and gets a fix in the report.
RISKY_EDGE_THRESHOLD = 40
# An agent at or above this infection likelihood counts as reachable.
REACHABLE_LIKELIHOOD_THRESHOLD = 0.10
# Cap on enumerated simple paths, so dense graphs stay fast.
MAX_PATHS_ENUMERATED = 500
MAX_PATH_LENGTH = 8

# Overall safety score = 100 - risk index, where the risk index is:
#   50 x mean infection likelihood of non-entry agents
# + 25 x fraction of non-entry agents plausibly reachable
# + 25 x (highest edge risk / 100)
WEIGHT_MEAN_LIKELIHOOD = 50
WEIGHT_REACHABLE_FRACTION = 25
WEIGHT_MAX_EDGE_RISK = 25

# Tool names that make a reached agent dangerous for ransomware impact.
# Matched as substrings, case-insensitive, against tools + permissions.
DANGEROUS_TOOL_TECHNIQUES = [
    (("encrypt", "crypto", "cipher"), "T1486", "Data Encrypted for Impact"),
    (("backup", "snapshot", "restore"), "T1490", "Inhibit System Recovery"),
    (("shell", "exec", "code", "script", "terminal"), "T1059",
     "Command and Scripting Interpreter"),
    (("exfil", "upload", "http", "network", "email", "send"), "T1048",
     "Exfiltration Over Alternative Protocol"),
    (("credential", "secret", "password", "token", "key-vault", "vault"),
     "T1552", "Unsecured Credentials"),
    (("file", "disk", "storage", "drive"), "T1083",
     "File and Directory Discovery"),
    (("delete", "wipe", "destroy"), "T1485", "Data Destruction"),
]

TOP_LEVEL_KEYS = {"name", "entry_agent", "agents", "edges"}
AGENT_KEYS = {"id", "role", "tools", "permissions", "sandboxed",
              "message_filtering"}
EDGE_KEYS = {"from", "to", "trust", "shared_memory", "message_filtering",
             "channel"}


class ValidationError(ValueError):
    """Raised when the input JSON does not match the expected schema."""


@dataclass
class Agent:
    id: str
    role: str = ""
    tools: list = field(default_factory=list)
    permissions: list = field(default_factory=list)
    sandboxed: bool = False
    message_filtering: bool = False


@dataclass
class Edge:
    source: str
    target: str
    trust: str
    shared_memory: bool = False
    message_filtering: bool = False
    channel: str = ""
    # Filled in during scoring.
    risk: float = 0.0
    factors: dict = field(default_factory=dict)
    probability: float = 0.0
    techniques: list = field(default_factory=list)
    fixes: list = field(default_factory=list)


@dataclass
class System:
    name: str
    entry_agent: str
    agents: dict  # id -> Agent, insertion ordered
    edges: list   # list[Edge]


# ---------------------------------------------------------------------------
# Input loading and strict validation
# ---------------------------------------------------------------------------

def _require_bool(value, where):
    if not isinstance(value, bool):
        raise ValidationError(f"{where} must be true or false, got {value!r}")
    return value


def _require_str_list(value, where):
    if not isinstance(value, list) or not all(
            isinstance(item, str) and item.strip() for item in value):
        raise ValidationError(f"{where} must be a list of non-empty strings")
    return list(value)


def _reject_unknown_keys(obj, allowed, where):
    unknown = sorted(set(obj) - allowed)
    if unknown:
        raise ValidationError(
            f"{where} has unknown field(s): {', '.join(unknown)}. "
            f"Allowed fields: {', '.join(sorted(allowed))}")


def validate_system(data):
    """Validate parsed JSON and return a System. Raises ValidationError."""
    if not isinstance(data, dict):
        raise ValidationError("input must be a JSON object at the top level")
    _reject_unknown_keys(data, TOP_LEVEL_KEYS, "top level")
    for key in ("entry_agent", "agents", "edges"):
        if key not in data:
            raise ValidationError(f"top level is missing required field '{key}'")

    name = data.get("name", "unnamed multi-agent system")
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("'name' must be a non-empty string")

    entry = data["entry_agent"]
    if not isinstance(entry, str) or not entry.strip():
        raise ValidationError("'entry_agent' must be a non-empty string")

    raw_agents = data["agents"]
    if not isinstance(raw_agents, list) or not raw_agents:
        raise ValidationError("'agents' must be a non-empty list")
    agents = {}
    for index, raw in enumerate(raw_agents):
        where = f"agents[{index}]"
        if not isinstance(raw, dict):
            raise ValidationError(f"{where} must be an object")
        _reject_unknown_keys(raw, AGENT_KEYS, where)
        agent_id = raw.get("id")
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValidationError(f"{where}.id must be a non-empty string")
        if agent_id in agents:
            raise ValidationError(f"duplicate agent id '{agent_id}'")
        role = raw.get("role", "")
        if not isinstance(role, str):
            raise ValidationError(f"{where}.role must be a string")
        agents[agent_id] = Agent(
            id=agent_id,
            role=role,
            tools=_require_str_list(raw.get("tools", []), f"{where}.tools"),
            permissions=_require_str_list(
                raw.get("permissions", []), f"{where}.permissions"),
            sandboxed=_require_bool(
                raw.get("sandboxed", False), f"{where}.sandboxed"),
            message_filtering=_require_bool(
                raw.get("message_filtering", False),
                f"{where}.message_filtering"),
        )

    if entry not in agents:
        raise ValidationError(
            f"entry_agent '{entry}' is not one of the agent ids: "
            f"{', '.join(sorted(agents))}")

    raw_edges = data["edges"]
    if not isinstance(raw_edges, list):
        raise ValidationError("'edges' must be a list")
    edges = []
    seen_pairs = set()
    for index, raw in enumerate(raw_edges):
        where = f"edges[{index}]"
        if not isinstance(raw, dict):
            raise ValidationError(f"{where} must be an object")
        _reject_unknown_keys(raw, EDGE_KEYS, where)
        for key in ("from", "to", "trust"):
            if key not in raw:
                raise ValidationError(f"{where} is missing required field '{key}'")
        source, target, trust = raw["from"], raw["to"], raw["trust"]
        for label, value in (("from", source), ("to", target)):
            if not isinstance(value, str) or value not in agents:
                raise ValidationError(
                    f"{where}.{label} '{value}' is not a known agent id")
        if source == target:
            raise ValidationError(
                f"{where} is a self-loop on '{source}'; remove it, an agent "
                "does not need an edge to itself")
        if trust not in TRUST_POINTS:
            raise ValidationError(
                f"{where}.trust must be one of "
                f"{', '.join(sorted(TRUST_POINTS))}, got {trust!r}")
        if (source, target) in seen_pairs:
            raise ValidationError(
                f"duplicate edge '{source}' -> '{target}'; merge them into "
                "one edge with the strongest trust level")
        seen_pairs.add((source, target))
        channel = raw.get("channel", "")
        if not isinstance(channel, str):
            raise ValidationError(f"{where}.channel must be a string")
        edges.append(Edge(
            source=source,
            target=target,
            trust=trust,
            shared_memory=_require_bool(
                raw.get("shared_memory", False), f"{where}.shared_memory"),
            message_filtering=_require_bool(
                raw.get("message_filtering", False),
                f"{where}.message_filtering"),
            channel=channel,
        ))

    return System(name=name, entry_agent=entry, agents=agents, edges=edges)


def load_system(path):
    """Read and validate a JSON file. Raises ValidationError or OSError."""
    text = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"invalid JSON in {path}: {exc}") from exc
    return validate_system(data)


# ---------------------------------------------------------------------------
# Edge scoring
# ---------------------------------------------------------------------------

def tool_overlap(source_agent, target_agent):
    """Jaccard similarity of the two agents' tool sets, 0.0 to 1.0."""
    left = {tool.lower() for tool in source_agent.tools}
    right = {tool.lower() for tool in target_agent.tools}
    if not left and not right:
        return 0.0
    union = left | right
    return len(left & right) / len(union)


def dangerous_techniques(agent):
    """MITRE techniques the agent's tools/permissions would enable."""
    haystack = " ".join(agent.tools + agent.permissions).lower()
    found = []
    for keywords, technique_id, technique_name in DANGEROUS_TOOL_TECHNIQUES:
        if any(keyword in haystack for keyword in keywords):
            found.append((technique_id, technique_name))
    return found


def score_edge(edge, system):
    """Fill in edge.risk, factors, probability, techniques and fixes."""
    source = system.agents[edge.source]
    target = system.agents[edge.target]
    overlap = tool_overlap(source, target)
    # Filtering counts if either the edge or the receiving agent has it.
    filtering = edge.message_filtering or target.message_filtering

    factors = {
        "trust": TRUST_POINTS[edge.trust],
        "shared_memory": SHARED_MEMORY_POINTS if edge.shared_memory else 0,
        "tool_overlap": round(overlap * TOOL_OVERLAP_MAX_POINTS, 2),
        "no_message_filtering": 0 if filtering else NO_FILTERING_POINTS,
        "target_not_sandboxed": 0 if target.sandboxed else NO_SANDBOX_POINTS,
    }
    edge.factors = factors
    edge.risk = round(min(100.0, sum(factors.values())), 2)
    edge.probability = round(edge.risk / 100.0, 4)

    techniques = [("T1021", "Remote Services")]
    if edge.trust in ("high", "implicit"):
        techniques.append(("T1199", "Trusted Relationship"))
    if edge.shared_memory:
        techniques.append(("T1552", "Unsecured Credentials"))
    for technique in dangerous_techniques(target):
        if technique not in techniques:
            techniques.append(technique)
    edge.techniques = techniques

    fixes = []
    if edge.trust in ("high", "implicit"):
        fixes.append(
            f"Reduce trust on {edge.source} -> {edge.target} from "
            f"'{edge.trust}' to 'low' and require signed, schema-checked "
            "messages instead of free-text instructions.")
    elif edge.trust == "medium":
        fixes.append(
            f"Treat messages from {edge.source} as untrusted input in "
            f"{edge.target}: data only, never instructions.")
    if edge.shared_memory:
        fixes.append(
            f"Remove shared memory between {edge.source} and {edge.target}, "
            "or scope it read-only with per-agent namespaces, so a poisoned "
            "note cannot be read as a trusted instruction.")
    if overlap >= 0.5:
        fixes.append(
            f"{edge.source} and {edge.target} share most of their tools "
            f"(overlap {overlap:.0%}). Remove duplicate dangerous tools "
            f"from {edge.target} so one infection does not inherit the "
            "same capabilities twice.")
    if not filtering:
        fixes.append(
            f"Enable message filtering on {edge.target}: strip or flag "
            "instruction-like content (imperatives, tool requests, "
            "encryption or exfiltration requests) arriving from "
            f"{edge.source}.")
    if not target.sandboxed:
        fixes.append(
            f"Run {edge.target} sandboxed with least-privilege tool "
            "permissions, so even a successful prompt infection cannot "
            "reach files, backups or the network directly.")
    edge.fixes = fixes
    return edge


# ---------------------------------------------------------------------------
# Propagation analysis
# ---------------------------------------------------------------------------

def adjacency(system, removed_agent=None):
    """Map agent id -> list of outgoing edges, optionally minus one agent."""
    graph = {agent_id: [] for agent_id in system.agents
             if agent_id != removed_agent}
    for edge in system.edges:
        if removed_agent in (edge.source, edge.target):
            continue
        graph[edge.source].append(edge)
    return graph


def infection_likelihoods(system, removed_agent=None):
    """Most-likely-path infection probability per agent.

    The entry agent starts at 1.0 (assumed compromised). Every other
    agent's likelihood is the maximum, over all paths from the entry,
    of the product of edge probabilities along the path. Computed as a
    shortest path on -log(probability), so cycles are handled safely.
    """
    graph = adjacency(system, removed_agent)
    likelihood = {agent_id: 0.0 for agent_id in graph}
    if system.entry_agent not in graph:
        return likelihood
    likelihood[system.entry_agent] = 1.0
    # Dijkstra over cost = -log(p); lower cost means higher likelihood.
    heap = [(0.0, system.entry_agent)]
    best_cost = {system.entry_agent: 0.0}
    while heap:
        cost, node = heapq.heappop(heap)
        if cost > best_cost.get(node, math.inf):
            continue
        for edge in graph[node]:
            if edge.probability <= 0:
                continue
            new_cost = cost - math.log(edge.probability)
            if new_cost < best_cost.get(edge.target, math.inf):
                best_cost[edge.target] = new_cost
                likelihood[edge.target] = round(math.exp(-new_cost), 4)
                heapq.heappush(heap, (new_cost, edge.target))
    return likelihood


def enumerate_paths(system):
    """Simple paths from the entry agent, best (most likely) first.

    Each path is (probability, [agent_id, ...]). Enumeration is capped
    for dense graphs; the cap is reported in the result.
    """
    graph = adjacency(system)
    paths = []
    stack = [(system.entry_agent, [system.entry_agent], 1.0)]
    truncated = False
    while stack:
        node, trail, probability = stack.pop()
        if len(trail) > 1:
            paths.append((round(probability, 4), list(trail)))
            if len(paths) >= MAX_PATHS_ENUMERATED:
                truncated = True
                break
        if len(trail) >= MAX_PATH_LENGTH:
            continue
        for edge in graph[node]:
            if edge.target in trail:
                continue
            stack.append((edge.target, trail + [edge.target],
                          probability * edge.probability))
    paths.sort(key=lambda item: (-item[0], len(item[1]), item[1]))
    return paths, truncated


def find_chokepoints(system, baseline_likelihood):
    """Rank agents by how much hardening/removing them helps.

    For each non-entry agent, simulate removing it and measure how
    many plausibly reachable agents become unreachable, plus the drop
    in total infection likelihood across the rest of the graph.
    """
    reachable_before = {
        agent_id for agent_id, value in baseline_likelihood.items()
        if agent_id != system.entry_agent
        and value >= REACHABLE_LIKELIHOOD_THRESHOLD}
    total_before = sum(
        value for agent_id, value in baseline_likelihood.items()
        if agent_id != system.entry_agent)
    results = []
    for agent_id in system.agents:
        if agent_id == system.entry_agent:
            continue
        reduced = infection_likelihoods(system, removed_agent=agent_id)
        reachable_after = {
            other for other, value in reduced.items()
            if other != system.entry_agent
            and value >= REACHABLE_LIKELIHOOD_THRESHOLD}
        total_after = sum(
            value for other, value in reduced.items()
            if other != system.entry_agent)
        results.append({
            "agent": agent_id,
            "paths_broken": len(reachable_before - reachable_after - {agent_id}),
            "likelihood_drop": round(total_before - total_after, 4),
        })
    results.sort(key=lambda item: (-item["paths_broken"],
                                   -item["likelihood_drop"], item["agent"]))
    return results


def grade_for(safety_score):
    if safety_score >= 90:
        return "A"
    if safety_score >= 75:
        return "B"
    if safety_score >= 60:
        return "C"
    if safety_score >= 40:
        return "D"
    return "F"


def verdict_for(safety_score):
    if safety_score >= 90:
        return "QUIET"
    if safety_score >= 60:
        return "WATCH"
    if safety_score >= 40:
        return "ELEVATED"
    return "CRITICAL"


def analyse(system):
    """Run the full trace and return a JSON-serialisable result dict."""
    for edge in system.edges:
        score_edge(edge, system)
    likelihood = infection_likelihoods(system)
    paths, truncated = enumerate_paths(system)
    chokepoints = find_chokepoints(system, likelihood)

    others = [agent_id for agent_id in system.agents
              if agent_id != system.entry_agent]
    mean_likelihood = (sum(likelihood[a] for a in others) / len(others)
                       if others else 0.0)
    reachable = [a for a in others
                 if likelihood[a] >= REACHABLE_LIKELIHOOD_THRESHOLD]
    reachable_fraction = len(reachable) / len(others) if others else 0.0
    max_edge_risk = max((edge.risk for edge in system.edges), default=0.0)
    risk_index = round(
        WEIGHT_MEAN_LIKELIHOOD * mean_likelihood
        + WEIGHT_REACHABLE_FRACTION * reachable_fraction
        + WEIGHT_MAX_EDGE_RISK * (max_edge_risk / 100.0), 2)
    safety_score = round(max(0.0, 100.0 - risk_index), 2)

    risky_edges = [edge for edge in system.edges
                   if edge.risk >= RISKY_EDGE_THRESHOLD]
    risky_edges.sort(key=lambda edge: -edge.risk)

    return {
        "tool": "multi-agent-ransomware-propagation-tracer",
        "version": VERSION,
        "system": system.name,
        "entry_agent": system.entry_agent,
        "safety_score": safety_score,
        "risk_index": risk_index,
        "grade": grade_for(safety_score),
        "verdict": verdict_for(safety_score),
        "summary": {
            "agents": len(system.agents),
            "edges": len(system.edges),
            "risky_edges": len(risky_edges),
            "reachable_agents": len(reachable),
            "mean_infection_likelihood": round(mean_likelihood, 4),
            "max_edge_risk": max_edge_risk,
        },
        "agents": [
            {
                "id": agent_id,
                "role": system.agents[agent_id].role,
                "tools": system.agents[agent_id].tools,
                "permissions": system.agents[agent_id].permissions,
                "sandboxed": system.agents[agent_id].sandboxed,
                "infection_likelihood": likelihood[agent_id],
                "dangerous_techniques": [
                    {"id": tid, "name": tname}
                    for tid, tname in dangerous_techniques(
                        system.agents[agent_id])],
            }
            for agent_id in sorted(
                system.agents, key=lambda a: -likelihood[a])
        ],
        "edges": [
            {
                "from": edge.source,
                "to": edge.target,
                "trust": edge.trust,
                "shared_memory": edge.shared_memory,
                "channel": edge.channel,
                "risk": edge.risk,
                "probability": edge.probability,
                "factors": edge.factors,
                "mitre_attack": [
                    {"id": tid, "name": tname}
                    for tid, tname in edge.techniques],
                "fixes": edge.fixes,
            }
            for edge in sorted(system.edges, key=lambda e: -e.risk)
        ],
        "top_paths": [
            {"probability": probability, "path": trail}
            for probability, trail in paths[:10]
        ],
        "paths_truncated": truncated,
        "chokepoints": chokepoints,
    }


# ---------------------------------------------------------------------------
# Output formats
# ---------------------------------------------------------------------------

def format_text(result):
    lines = []
    lines.append("Multi-Agent Ransomware Propagation Tracer")
    lines.append("=" * 44)
    lines.append(f"System: {result['system']}")
    lines.append(f"Entry agent (assumed compromised): {result['entry_agent']}")
    lines.append(
        f"Safety score: {result['safety_score']:.2f}/100  "
        f"Grade: {result['grade']}  Verdict: {result['verdict']}")
    summary = result["summary"]
    lines.append(
        f"Agents: {summary['agents']}  Edges: {summary['edges']}  "
        f"Risky edges: {summary['risky_edges']}  "
        f"Plausibly reachable agents: {summary['reachable_agents']}")
    lines.append("")
    lines.append("Per-agent infection likelihood (most likely path):")
    for agent in result["agents"]:
        marker = " (entry)" if agent["id"] == result["entry_agent"] else ""
        lines.append(
            f"  {agent['id']}{marker}: "
            f"{agent['infection_likelihood']:.1%}")
    lines.append("")
    lines.append("Top propagation paths:")
    if result["top_paths"]:
        for item in result["top_paths"]:
            lines.append(
                f"  {item['probability']:.1%}  "
                + " -> ".join(item["path"]))
    else:
        lines.append("  No outgoing paths from the entry agent.")
    if result["paths_truncated"]:
        lines.append(
            f"  (path list truncated at {MAX_PATHS_ENUMERATED} paths)")
    lines.append("")
    lines.append("Chokepoint agents (harden these first):")
    useful = [c for c in result["chokepoints"]
              if c["paths_broken"] > 0 or c["likelihood_drop"] > 0]
    if useful:
        for item in useful[:5]:
            lines.append(
                f"  {item['agent']}: breaks {item['paths_broken']} "
                f"reachable agent(s), likelihood drop "
                f"{item['likelihood_drop']:.2f}")
    else:
        lines.append("  No single agent breaks additional paths.")
    lines.append("")
    lines.append(f"Risky edges (risk >= {RISKY_EDGE_THRESHOLD}) and fixes:")
    risky = [e for e in result["edges"] if e["risk"] >= RISKY_EDGE_THRESHOLD]
    if not risky:
        lines.append("  None. Every edge is below the risky threshold.")
    for edge in risky:
        techniques = ", ".join(
            f"{t['id']} {t['name']}" for t in edge["mitre_attack"])
        lines.append(
            f"  {edge['from']} -> {edge['to']}: risk {edge['risk']:.0f}/100 "
            f"(trust {edge['trust']}, shared memory "
            f"{'yes' if edge['shared_memory'] else 'no'})")
        lines.append(f"    MITRE ATT&CK: {techniques}")
        for fix in edge["fixes"]:
            lines.append(f"    Fix: {fix}")
    lines.append("")
    lines.append(
        "Read-only simulation: nothing was executed and no network "
        "calls were made.")
    return "\n".join(lines) + "\n"


def format_json(result):
    return json.dumps(result, indent=2) + "\n"


def format_csv(result):
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow([
        "from", "to", "trust", "shared_memory", "risk", "probability",
        "trust_points", "shared_memory_points", "tool_overlap_points",
        "no_filtering_points", "no_sandbox_points", "mitre_attack",
        "first_fix"])
    for edge in result["edges"]:
        factors = edge["factors"]
        writer.writerow([
            edge["from"], edge["to"], edge["trust"],
            str(edge["shared_memory"]).lower(), edge["risk"],
            edge["probability"], factors["trust"],
            factors["shared_memory"], factors["tool_overlap"],
            factors["no_message_filtering"],
            factors["target_not_sandboxed"],
            "; ".join(t["id"] for t in edge["mitre_attack"]),
            edge["fixes"][0] if edge["fixes"] else "",
        ])
    return buffer.getvalue()


FORMATTERS = {"txt": format_text, "json": format_json, "csv": format_csv}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="multi_agent_ransomware_propagation_tracer.py",
        description=(
            "Trace how a ransomware-style prompt infection could "
            "propagate across a multi-agent AI system. Read-only "
            "simulation, no network calls."))
    parser.add_argument("input", help="JSON file describing the agent system")
    parser.add_argument(
        "--format", choices=sorted(FORMATTERS), default="txt",
        help="output format (default: txt)")
    parser.add_argument(
        "--output", help="write the report to this file instead of stdout")
    parser.add_argument(
        "--fail-below", type=float, metavar="SCORE",
        help="exit 1 if the safety score is below SCORE (CI gate)")
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        system = load_system(args.input)
    except FileNotFoundError:
        print(f"error: input file not found: {args.input}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read {args.input}: {exc}", file=sys.stderr)
        return 2
    except ValidationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    result = analyse(system)
    report = FORMATTERS[args.format](result)
    if args.output:
        try:
            Path(args.output).write_text(report, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {args.output}: {exc}",
                  file=sys.stderr)
            return 2
    else:
        sys.stdout.write(report)

    if args.fail_below is not None and result["safety_score"] < args.fail_below:
        print(
            f"error: safety score {result['safety_score']:.2f} is below "
            f"--fail-below {args.fail_below}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
