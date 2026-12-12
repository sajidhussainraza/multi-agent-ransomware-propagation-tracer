# Changelog

## [1.0.0] - 2026-12-12

### Added
- Multi-Agent Ransomware Propagation Tracer: dependency-free Python
  CLI that traces how a ransomware-style prompt infection could
  propagate from a compromised entry agent across a multi-agent AI
  system described in JSON.
- Explainable per-edge risk scoring (trust level, shared memory, tool
  overlap, message filtering, sandboxing), per-agent infection
  likelihood from the most likely path, top propagation paths, and
  chokepoint agents whose hardening breaks the most paths.
- Safety score out of 100, grade A-F, verdict (QUIET / WATCH /
  ELEVATED / CRITICAL), MITRE ATT&CK mapping, and a plain-language
  fix for every risky edge.
- Text, JSON and CSV output, `--fail-below` CI gate, strict input
  validation with clear error messages.
- Three synthetic samples (quiet 97.04/A, watch 68.49/C, critical
  11.84/F) with recorded outputs, a classroom lab guide, scoring and
  propagation-model docs, and tests.
