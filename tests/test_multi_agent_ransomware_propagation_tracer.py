#!/usr/bin/env python3
"""Tests for multi_agent_ransomware_propagation_tracer.

Run with: python3 tests/run_tests.py
Standard library only.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import multi_agent_ransomware_propagation_tracer as tracer

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def base_system():
    return {
        "name": "test mesh",
        "entry_agent": "a",
        "agents": [
            {"id": "a", "role": "entry", "tools": ["web-fetch", "file-read"],
             "permissions": [], "sandboxed": False,
             "message_filtering": False},
            {"id": "b", "role": "middle", "tools": ["file-read", "shell-exec"],
             "permissions": [], "sandboxed": False,
             "message_filtering": False},
            {"id": "c", "role": "leaf", "tools": ["encrypt-tool", "file-read"],
             "permissions": [], "sandboxed": False,
             "message_filtering": False},
            {"id": "d", "role": "isolated", "tools": ["search"],
             "permissions": [], "sandboxed": True,
             "message_filtering": True},
        ],
        "edges": [
            {"from": "a", "to": "b", "trust": "implicit",
             "shared_memory": True, "message_filtering": False},
            {"from": "b", "to": "c", "trust": "high",
             "shared_memory": False, "message_filtering": False},
        ],
    }


def analyse(data):
    return tracer.analyse(tracer.validate_system(data))


class TestValidation(unittest.TestCase):
    def test_valid_system_loads(self):
        system = tracer.validate_system(base_system())
        self.assertEqual(system.entry_agent, "a")
        self.assertEqual(len(system.agents), 4)
        self.assertEqual(len(system.edges), 2)

    def test_missing_entry_agent_rejected(self):
        data = base_system()
        del data["entry_agent"]
        with self.assertRaises(tracer.ValidationError):
            tracer.validate_system(data)

    def test_unknown_top_level_field_rejected(self):
        data = base_system()
        data["surprise"] = True
        with self.assertRaises(tracer.ValidationError):
            tracer.validate_system(data)

    def test_unknown_agent_field_rejected(self):
        data = base_system()
        data["agents"][0]["password"] = "hunter2"
        with self.assertRaises(tracer.ValidationError):
            tracer.validate_system(data)

    def test_duplicate_agent_id_rejected(self):
        data = base_system()
        data["agents"].append({"id": "a", "tools": []})
        with self.assertRaises(tracer.ValidationError):
            tracer.validate_system(data)

    def test_entry_agent_must_exist(self):
        data = base_system()
        data["entry_agent"] = "ghost"
        with self.assertRaises(tracer.ValidationError):
            tracer.validate_system(data)

    def test_edge_to_unknown_agent_rejected(self):
        data = base_system()
        data["edges"][0]["to"] = "ghost"
        with self.assertRaises(tracer.ValidationError):
            tracer.validate_system(data)

    def test_self_loop_rejected(self):
        data = base_system()
        data["edges"].append({"from": "a", "to": "a", "trust": "low"})
        with self.assertRaises(tracer.ValidationError):
            tracer.validate_system(data)

    def test_bad_trust_level_rejected(self):
        data = base_system()
        data["edges"][0]["trust"] = "total"
        with self.assertRaises(tracer.ValidationError):
            tracer.validate_system(data)

    def test_duplicate_edge_rejected(self):
        data = base_system()
        data["edges"].append(dict(data["edges"][0]))
        with self.assertRaises(tracer.ValidationError):
            tracer.validate_system(data)

    def test_non_bool_flag_rejected(self):
        data = base_system()
        data["agents"][0]["sandboxed"] = "yes"
        with self.assertRaises(tracer.ValidationError):
            tracer.validate_system(data)

    def test_tools_must_be_string_list(self):
        data = base_system()
        data["agents"][0]["tools"] = "web-fetch"
        with self.assertRaises(tracer.ValidationError):
            tracer.validate_system(data)

    def test_invalid_json_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(tracer.ValidationError):
                tracer.load_system(path)


class TestEdgeScoring(unittest.TestCase):
    def test_trust_points_increase_with_trust(self):
        risks = []
        for trust in ("none", "low", "medium", "high", "implicit"):
            data = base_system()
            data["edges"] = [{"from": "a", "to": "b", "trust": trust,
                              "shared_memory": False,
                              "message_filtering": True}]
            data["agents"][1]["sandboxed"] = True
            result = analyse(data)
            risks.append(result["edges"][0]["risk"])
        self.assertEqual(risks, sorted(risks))
        self.assertLess(risks[0], risks[-1])

    def test_shared_memory_adds_points(self):
        plain = base_system()
        plain["edges"][0]["shared_memory"] = False
        shared = base_system()
        self.assertEqual(
            analyse(shared)["edges"][0]["risk"]
            - analyse(plain)["edges"][0]["risk"],
            tracer.SHARED_MEMORY_POINTS)

    def test_filtering_and_sandbox_reduce_risk(self):
        exposed = analyse(base_system())["edges"][0]["risk"]
        data = base_system()
        data["edges"][0]["message_filtering"] = True
        data["agents"][1]["sandboxed"] = True
        hardened = analyse(data)["edges"][0]["risk"]
        self.assertEqual(exposed - hardened,
                         tracer.NO_FILTERING_POINTS
                         + tracer.NO_SANDBOX_POINTS)

    def test_tool_overlap_jaccard(self):
        left = tracer.Agent(id="x", tools=["a", "b", "c"])
        right = tracer.Agent(id="y", tools=["b", "c", "d"])
        self.assertAlmostEqual(tracer.tool_overlap(left, right), 0.5)
        empty = tracer.Agent(id="z", tools=[])
        self.assertEqual(tracer.tool_overlap(empty, empty), 0.0)

    def test_edge_risk_never_exceeds_100(self):
        result = analyse(base_system())
        for edge in result["edges"]:
            self.assertLessEqual(edge["risk"], 100)
            self.assertGreaterEqual(edge["risk"], 0)

    def test_risky_edge_gets_fixes_and_mitre(self):
        result = analyse(base_system())
        top = result["edges"][0]
        self.assertGreaterEqual(top["risk"], tracer.RISKY_EDGE_THRESHOLD)
        self.assertTrue(top["fixes"])
        technique_ids = {t["id"] for t in top["mitre_attack"]}
        self.assertIn("T1021", technique_ids)
        self.assertIn("T1199", technique_ids)  # implicit trust

    def test_encryption_tool_maps_to_t1486(self):
        result = analyse(base_system())
        edge_bc = [e for e in result["edges"] if e["to"] == "c"][0]
        self.assertIn("T1486", {t["id"] for t in edge_bc["mitre_attack"]})


class TestPropagation(unittest.TestCase):
    def test_entry_likelihood_is_one(self):
        result = analyse(base_system())
        entry = [a for a in result["agents"] if a["id"] == "a"][0]
        self.assertEqual(entry["infection_likelihood"], 1.0)

    def test_likelihood_decays_along_chain(self):
        result = analyse(base_system())
        likelihood = {a["id"]: a["infection_likelihood"]
                      for a in result["agents"]}
        self.assertGreater(likelihood["b"], likelihood["c"])
        self.assertGreater(likelihood["c"], 0)

    def test_isolated_agent_has_zero_likelihood(self):
        result = analyse(base_system())
        likelihood = {a["id"]: a["infection_likelihood"]
                      for a in result["agents"]}
        self.assertEqual(likelihood["d"], 0.0)

    def test_likelihood_is_path_product(self):
        result = analyse(base_system())
        edges = {(e["from"], e["to"]): e["probability"]
                 for e in result["edges"]}
        likelihood = {a["id"]: a["infection_likelihood"]
                      for a in result["agents"]}
        self.assertAlmostEqual(
            likelihood["c"], edges[("a", "b")] * edges[("b", "c")],
            places=3)

    def test_best_path_wins_over_weaker_path(self):
        data = base_system()
        data["edges"].append({"from": "a", "to": "c", "trust": "none",
                              "shared_memory": False,
                              "message_filtering": True})
        data["agents"][2]["sandboxed"] = True
        result = analyse(data)
        likelihood = {a["id"]: a["infection_likelihood"]
                      for a in result["agents"]}
        via_b = analyse(base_system())
        via_b_c = [a for a in via_b["agents"] if a["id"] == "c"][0]
        # The weak direct edge must not lower c below the a->b->c route
        # by more than the sandbox change on c explains; it must be at
        # least the direct edge probability.
        direct = [e for e in result["edges"]
                  if (e["from"], e["to"]) == ("a", "c")][0]
        self.assertGreaterEqual(likelihood["c"], direct["probability"])
        self.assertGreater(via_b_c["infection_likelihood"], 0)

    def test_cycles_do_not_hang_or_inflate(self):
        data = base_system()
        data["edges"].append({"from": "c", "to": "b", "trust": "implicit",
                              "shared_memory": True,
                              "message_filtering": False})
        result = analyse(data)
        for agent in result["agents"]:
            self.assertLessEqual(agent["infection_likelihood"], 1.0)

    def test_top_paths_sorted_by_probability(self):
        result = analyse(base_system())
        probabilities = [p["probability"] for p in result["top_paths"]]
        self.assertEqual(probabilities, sorted(probabilities, reverse=True))
        self.assertEqual(result["top_paths"][0]["path"], ["a", "b"])

    def test_chokepoint_breaks_downstream(self):
        result = analyse(base_system())
        top = result["chokepoints"][0]
        self.assertEqual(top["agent"], "b")
        self.assertEqual(top["paths_broken"], 1)  # c becomes unreachable


class TestScoringAndGrades(unittest.TestCase):
    def test_grade_boundaries(self):
        self.assertEqual(tracer.grade_for(90), "A")
        self.assertEqual(tracer.grade_for(89.9), "B")
        self.assertEqual(tracer.grade_for(75), "B")
        self.assertEqual(tracer.grade_for(60), "C")
        self.assertEqual(tracer.grade_for(40), "D")
        self.assertEqual(tracer.grade_for(39.9), "F")

    def test_verdict_boundaries(self):
        self.assertEqual(tracer.verdict_for(95), "QUIET")
        self.assertEqual(tracer.verdict_for(70), "WATCH")
        self.assertEqual(tracer.verdict_for(50), "ELEVATED")
        self.assertEqual(tracer.verdict_for(10), "CRITICAL")

    def test_hardening_improves_safety_score(self):
        exposed = analyse(base_system())["safety_score"]
        data = base_system()
        for agent in data["agents"]:
            agent["sandboxed"] = True
            agent["message_filtering"] = True
        for edge in data["edges"]:
            edge["trust"] = "low"
            edge["shared_memory"] = False
            edge["message_filtering"] = True
        hardened = analyse(data)["safety_score"]
        self.assertGreater(hardened, exposed)


class TestExamplesAndFormats(unittest.TestCase):
    def test_shipped_samples_grade_as_documented(self):
        expected = {"quiet": ("A", "QUIET"), "watch": ("C", "WATCH"),
                    "critical": ("F", "CRITICAL")}
        for name, (grade, verdict) in expected.items():
            system = tracer.load_system(EXAMPLES / f"sample-{name}.json")
            result = tracer.analyse(system)
            self.assertEqual(result["grade"], grade, name)
            self.assertEqual(result["verdict"], verdict, name)

    def test_text_format_mentions_score_and_fixes(self):
        result = analyse(base_system())
        text = tracer.format_text(result)
        self.assertIn("Safety score:", text)
        self.assertIn("Fix:", text)
        self.assertIn("MITRE ATT&CK:", text)

    def test_json_format_round_trips(self):
        result = analyse(base_system())
        parsed = json.loads(tracer.format_json(result))
        self.assertEqual(parsed["grade"], result["grade"])
        self.assertEqual(parsed["entry_agent"], "a")

    def test_csv_format_has_header_and_edge_rows(self):
        result = analyse(base_system())
        lines = tracer.format_csv(result).strip().splitlines()
        self.assertTrue(lines[0].startswith("from,to,trust"))
        self.assertEqual(len(lines), 1 + len(result["edges"]))

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.json"
            good.write_text(json.dumps(base_system()), encoding="utf-8")
            out = Path(tmp) / "out.txt"
            self.assertEqual(
                tracer.main([str(good), "--output", str(out)]), 0)
            self.assertTrue(out.read_text(encoding="utf-8"))
            # --fail-below gate trips on this risky mesh.
            self.assertEqual(
                tracer.main([str(good), "--output", str(out),
                             "--fail-below", "99"]), 1)
            # Missing file and invalid content are usage errors (2).
            self.assertEqual(tracer.main([str(Path(tmp) / "nope.json")]), 2)
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps({"agents": []}), encoding="utf-8")
            self.assertEqual(tracer.main([str(bad)]), 2)


if __name__ == "__main__":
    unittest.main()
