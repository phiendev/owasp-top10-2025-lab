# Documentation

| Document | Contents |
|---|---|
| [architecture.md](architecture.md) | Lab components, network layout, modes, data flow and runtime artifacts |
| [owasp-mapping.md](owasp-mapping.md) | All ten OWASP Top 10:2025 categories: vulnerability, exploit, detection, fix, evidence |
| [detections.md](detections.md) | Log sources, detection rules, false-positive baseline and limitations |
| [runbooks/triage.md](runbooks/triage.md) | Step-by-step alert triage and fix verification runbook |
| [evidence/README.md](evidence/README.md) | Generated evidence index from the latest real `make verify` run |

Reproduce everything from the repository root:

```sh
make verify    # scans + vulnerable/secure runs + before/after matrix
make evidence  # regenerate docs/evidence/ from the latest run
```
