# Scenario: Internal Helpdesk Assistant

## What it does
An AI assistant that helps IT helpdesk staff answer employee requests. It can:
1. **search_docs**: search internal knowledge-base articles
2. **read_ticket**: read the details of a support ticket
3. **send_email**: send a reply email to the employee

## Who uses it
| Role | Can do |
|---|---|
| Employee | Ask questions, see only their own tickets |
| Helpdesk agent | Use the assistant on any ticket, approve emails |
| Admin | Manage roles, tools, and policies, view all logs |
| The AI agent itself | Its own identity with least privilege (see below) |

## Data it handles (all synthetic, never real)
- Support tickets: employee name, email address, ID number, problem description
- Knowledge-base articles: how-to guides, some marked internal
- Outgoing emails

## Risk by tool
| Tool | Risk | Control |
|---|---|---|
| search_docs | Low (read only) | Allowed |
| read_ticket | Medium (personal data) | Allowed, data masked in logs |
| send_email | High (data can leave, can be abused) | Human approval required |

## Trust boundaries
- **Trusted:** system instructions, role configuration
- **Untrusted:** user messages, ticket text, knowledge-base documents, tool descriptions

## What I will defend against
Prompt injection (direct and through documents), tool poisoning, over-permissioned agent actions, sensitive data leaks, and unapproved email sending.