# Evaluation Summary

This document summarises the evaluation performed for the NyxVAPT major project. Full methodology, hypotheses, detailed results, and discussion appear in the accompanying project report.

## Testbed Design

A purposive, stratified testbed of **eleven web domains** was organised into five escalating defensive-maturity phases:

1. Intentionally vulnerable benchmark sandboxes
2. Commercial SMB IT portal
3. Indian state government portals
4. Regional rural banks
5. High-profile cybersecurity vendor and Tier-1 commercial banking portals

The progression was designed to exercise the workbench across widely different security postures while remaining within ethical and authorised scope.

## Aggregate Results

Across all eleven scans NyxVAPT completed every assessment lifecycle without crashes or external telemetry leakage.

| Metric                                      | Result                          |
|---------------------------------------------|---------------------------------|
| Targets                                     | 11                              |
| Cumulative native PDF report pages          | 1,176                           |
| Validated findings                          | 5,421                           |
| Affected URLs                               | 1,745                           |
| Findings concentrated in OWASP A05 + A08    | 97.07%                          |
| Generative Ollama executive synthesis       | 9 / 11 scans (81.82%)           |
| Hallucinated CVEs or fabricated domains     | 0                               |
| End-to-end report completion (with fallback)| 100%                            |

Primary concentration of findings was in:

- **OWASP A05:2021 – Security Misconfiguration**
- **OWASP A08:2021 – Software and Data Integrity Failures**

## Local LLM Layer

The optional reporting layer used a locally hosted Ollama instance (`llama3.2:latest`).

- Full generative executive synthesis succeeded on 9 of 11 scans.
- Zero hallucinated CVEs or fabricated domains were observed in the successful runs.
- On the remaining two scans a graceful deterministic fallback ensured complete report generation.
- All LLM interaction remained local; no findings or target data were transmitted externally.

## Comparison with Minor-Project Prototype

Relative to the earlier single-process CustomTkinter prototype, the NyxVAPT workbench reduced the effort required to organise, revisit, and report results while adding:

- Persistent SQLite storage
- Visual attack-surface mapping
- Structured evidence vault with screenshot capture
- Authenticated scanning support
- Modern multi-format exports (including SARIF 2.1.0 and native PDF)
- Automated compliance mapping
- Privacy-preserving analytical assistance via local LLM

## Limitations Observed

- Current focus is web targets (no full exploitation or multi-target orchestration layer).
- Summary quality depends on the chosen local model.
- Template coverage, while practical, is not exhaustive of all possible web vulnerability classes.

## Artefacts

Selected screenshots documenting the UI surfaces (Initiate, Scan, Findings, Surface, Timeline, Report) across the testbed targets are available in the documentation gallery. Full per-target PDF reports were generated during evaluation and formed part of the academic submission.

For complete details, hypotheses, research design, and discussion, refer to the major project report included in this repository.
