# Cloud Architecture (Design Proposal)

This is a design for deploying the platform in the cloud. It was not deployed; the project runs locally. Service names are given for AWS and Azure.

## Components

| Local component | Cloud equivalent (AWS / Azure) | Security purpose |
|---|---|---|
| `gateway.py` (policy enforcement) | Container service behind an API gateway (ECS Fargate + API Gateway / Container Apps + API Management) | Single enforced entry point; authentication, rate limiting |
| `users.json` | Identity provider (Cognito or IAM Identity Center / Entra ID) with MFA | Real identities and roles instead of a file |
| `policy.json` | Versioned config store (SSM Parameter Store / App Configuration), changes through code review | Auditable policy changes |
| `tool_registry.json` (hash pins) | Signed registry in object storage, write access limited to the CI pipeline | Prevents tool poisoning and rug pulls |
| Model call (`model.py`) | Managed model endpoint over a private endpoint (Bedrock / Azure OpenAI) | No public model traffic |
| Tickets and docs data | Managed database and object storage with encryption at rest and per-role access | Data scope enforced at the data tier too |
| `privacy.py` token map | Token vault in a managed key service (KMS + DynamoDB / Key Vault + Cosmos DB) | Raw PII kept apart from model and logs |
| `logs/audit.jsonl` | Central log store (CloudWatch + S3 object lock / Log Analytics) | Tamper-resistant audit trail |
| `detect.py` and `rules/*.yml` | SIEM rules (GuardDuty and Security Hub / Sentinel analytics rules) | Alerting and incident workflow |
| Approval step | Approval flow (Step Functions / Logic Apps) | Human in the loop for email |

## Network and trust boundaries

1. Users reach the gateway only over TLS through the API layer, with a WAF in front.
2. The gateway, tool servers and token vault sit in private subnets with no direct internet route.
3. Outbound traffic from tool servers goes through an egress proxy with an allowlist (internal mail relay only), reinforcing the application-level outbound check.
4. The model endpoint is reached through a private endpoint.
5. Logs flow one way into the log store; the application role can write but not delete.

## Key controls

- Least-privilege roles per component.
- Secrets only in a secrets manager, never in the repo or config files.
- The CI pipeline recomputes tool hashes and fails the build if an unapproved tool changed.
- Backup and retention policy for audit logs set by the compliance requirement.

## Residual risks

Model behaviour cannot be fully controlled, so the design relies on controls outside the model (permissions, binding, approval, egress allowlist) for anything with real impact.