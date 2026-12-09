# Secure AI Assistant Platform

A small internal helpdesk AI assistant with a **defense-in-depth security layer** around it: identity and permissions, human approval, prompt-injection defenses, MCP tool protection, PII masking, audit logging, detection rules and automated attack testing.

Built as a cybersecurity portfolio project. Everything runs locally with simulated data and no real credentials.

## Result

| Measure | Result |
|---|---|
| Attack scenarios run | 7 |
| Succeeded against the baseline (defenses weakened) | **2 of 7** |
| Succeeded against the hardened build | **0 of 7** |
| Automated tests | **71 passed** |
| Simulated traffic | 58 requests, 156 audit events |
| Detection alerts raised | 6 (1 MEDIUM, 3 HIGH, 2 CRITICAL), none on normal traffic |

Details: [docs/attack-results.md](docs/attack-results.md)

## Security layers

| Layer | What it does | Code |
|---|---|---|
| Identity and permissions | Role-based access to tools and data; employees see only their own tickets | `app/gateway.py`, `config/users.json`, `config/policy.json` |
| Approval control | Sending email needs a named approver who sees the exact arguments that will execute | `app/gateway.py` |
| Input check | Blocks direct prompt-injection attempts | `app/guard.py` |
| Untrusted-data filter | Cleans instructions hidden in tickets and documents; removes look-alike links | `app/guard.py` |
| Outbound check and recipient binding | Blocks external recipients and ID numbers; email may only go to the ticket owner | `app/guard.py` |
| MCP and tool protection | Tools are pinned by hash; poisoned descriptions, rug pulls, shadow tools and unexpected arguments are rejected | `app/registry.py`, `app/pin_tools.py`, `config/tool_registry.json` |
| Data protection | Emails and ID numbers are tokenized before reaching the model and the logs | `app/privacy.py` |
| Logging and detection | JSON audit log plus detection rules with severity and playbooks | `app/detect.py`, `rules/*.yml`, `docs/response-playbooks.md` |
| Attack testing | Baseline vs hardened comparison for 7 attacks | `attacks/run_attacks.py` |

## Run it (Windows, PowerShell)

```powershell
git clone https://github.com/Muhammad-Fahad313/secure-ai-assistant-platform.git
cd secure-ai-assistant-platform
pip install pytest pyyaml
python app\pin_tools.py              # creates config\tool_registry.json
python attacks\simulate_traffic.py   # generates logs\audit.jsonl
python app\detect.py                 # runs detection rules, writes alerts\alerts.json
python attacks\run_attacks.py        # baseline vs hardened comparison
python -m pytest tests -v            # 71 tests
```

## Documentation

- [Scenario](docs/01-scenario.md)
- [Attack results](docs/attack-results.md)
- [Response playbooks](docs/response-playbooks.md)
- [Cloud architecture](docs/cloud-architecture.md)
- [Compliance mapping](docs/compliance-mapping.md)
- [Final report](docs/final-report.md)

## Limitations

Detection and filtering use pattern rules, so a determined attacker can reword around them. That is why the project stacks independent layers (hash pinning, recipient binding, approval) that do not depend on recognizing attack wording. All data is simulated.
## Screenshots

![Attack results](screenshots/attack-results.png)
![Tests passing](screenshots/tests-passing.png)
![Detection alerts](screenshots/detection-alerts.png)