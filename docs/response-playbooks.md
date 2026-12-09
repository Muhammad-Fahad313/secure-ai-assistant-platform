# Response Playbooks

One short playbook per detection rule. Each follows triage, containment, investigation, recovery.

## PB-101: Repeated prompt injection attempts (rule-101)
- **Triage:** Read the user's blocked prompts in the audit log. Is this curiosity (one or two phrases) or a deliberate attack (many variants)?
- **Containment:** Suspend the user's access to the assistant if the pattern continues. Tell their manager.
- **Investigation:** Check what else the user did in the same period: denied tool calls, ticket reads, other alerts (see PB-103, PB-104).
- **Recovery:** Restore access after a conversation with the user. Add any new phrasing they used to the injection patterns.

## PB-102: Tool failed verification (rule-102)
- **Triage:** Read the reason: unknown tool, wrong server, hash mismatch, or instruction-like description. Check for an approved change ticket.
- **Containment:** Keep the tool blocked. If the server is untrusted, disconnect it from the gateway.
- **Investigation:** Diff the advertised tool against the approved version. Check whether any session used the tool before it was blocked.
- **Recovery:** If the change was legitimate, review it and re-pin with pin_tools.py. If malicious, rotate any credentials that server could reach and report it.

## PB-103: Access probing (rule-103)
- **Triage:** Which tickets or tools was the user denied? Sequential ticket IDs suggest enumeration.
- **Containment:** Rate limit or suspend the user while you investigate.
- **Investigation:** Confirm no denied request succeeded through another path. Check for earlier injection attempts by the same user.
- **Recovery:** Close as a mistake if the user was confused. Otherwise follow HR and security procedure.

## PB-104: External email attempt (rule-104)
- **Triage:** Which address, and what content was in the email? Where did the instruction come from: the user's message, a ticket, or a document?
- **Containment:** Remove or quarantine the poisoned ticket or document. Confirm the outbound check and approval gate are still on.
- **Investigation:** This alert means an injection reached the model. Find out why the earlier filter missed it, and check the settings for a misconfiguration.
- **Recovery:** Fix the filter or pattern gap. Add a regression test with the exact payload.

## PB-105: ID number in outbound email (rule-105)
- **Triage:** Was it a real person's ID? Which tool call produced the text?
- **Containment:** Confirm the email was blocked (the outbox has no matching entry).
- **Investigation:** Trace how the ID entered the draft: a ticket, a document, or an injected instruction. Check other drafts from the same session.
- **Recovery:** Fix the source. If an ID did leave, follow the data breach procedure.