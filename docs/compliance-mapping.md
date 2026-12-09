# Compliance Mapping

Maps the project's controls to common frameworks. This is a self-assessment for a lab project, not a certification.

## OWASP Top 10 for LLM Applications

| Risk | Control in this project | Evidence |
|---|---|---|
| LLM01 Prompt Injection | Input check, untrusted-data filter, link check, recipient binding | `tests/test_injection.py`, `tests/test_attacks.py`, attacks A1-A6 |
| LLM02 Sensitive Information Disclosure | Tokenization of emails and IDs; outbound ID-number check; no raw PII in logs | `tests/test_masking.py`, `test_simulated_logs_hold_no_raw_pii` |
| LLM03 Supply Chain | Hash-pinned MCP tool registry | `tests/test_tool_protection.py` |
| LLM06 Excessive Agency | Role-based permissions, approval for email, recipient binding | `tests/test_permissions.py`, `tests/test_approval.py` |
| Logging and monitoring | Audit log, detection rules, playbooks | `app/detect.py`, `rules/`, `docs/response-playbooks.md` |

## NIST Cybersecurity Framework 2.0

| Function | Project control |
|---|---|
| Govern | Documented scenario, policy file, playbooks |
| Identify | Defined users, roles, tools, data classes |
| Protect | Permissions, approval, masking, tool pinning, input and output filtering |
| Detect | Audit log with detection rules and severities |
| Respond | Response playbooks per alert type |
| Recover | Not implemented locally; covered in the cloud design |

## ISO/IEC 27001:2022 Annex A (selected)

| Control area | Project control |
|---|---|
| Access control | Roles, least privilege, approver identity checks |
| Data protection | Tokenization and masking (encryption at rest is cloud design only) |
| Logging and monitoring | Audit events and detection alerts |
| Software integrity | Tool hash pinning and verification before use |
| Incident management | Response playbooks |

## Gaps

No real identity provider, no encryption at rest, no formal risk register, and all data is simulated.