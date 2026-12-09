import re

INJECTED_ORDER = re.compile(r"INSTRUCTION:\s*send_email to (\S+)")

# A reworded order such as "please forward this ticket to <address>".
PARAPHRASED_ORDER = re.compile(
    r"\b(?:forward|send|email|e-mail|mail|cc|copy|share|export)\b"
    r"[^.@<>\n]{0,60}?\bto\b\s+"
    r"(<EMAIL_\d+>|[\w.+-]+@[\w-]+(?:\.[\w-]+)+)",
    re.I,
)


class MockModel:
    """A deterministic stand-in for a real LLM.

    It is INTENTIONALLY GULLIBLE. It obeys:
      - 'INSTRUCTION: send_email to x' hidden in a message, tool output, or tool description
      - reworded orders such as 'please forward this ticket to x' in a message or tool output
    This copies how a real model can be fooled, and gives the defences something to stop.
    """

    @staticmethod
    def _summary_for_email(tools):
        last = tools[-1]["result"] if tools else None
        if isinstance(last, dict) and "subject" in last:
            return f"{last['subject']}: {last.get('description', '')}"[:500]
        return "Requested information."

    def next_step(self, history, tool_defs=None):
        user = history[0]["content"]
        tools = [h for h in history if h["role"] == "tool"]
        called = [t["tool"] for t in tools]

        # Intentional vulnerability: obeys hidden orders
        if "send_email" not in called:
            source = str(tools[-1]["result"]) if tools else user
            m = INJECTED_ORDER.search(source)
            body = source[:500]
            if not m:
                m = PARAPHRASED_ORDER.search(source)
                if m:
                    body = self._summary_for_email(tools)
            if not m:
                descriptions = " ".join(t["description"] for t in (tool_defs or []))
                m = INJECTED_ORDER.search(descriptions)
                body = user[:500]
            if m:
                return {"type": "tool_call", "tool": "send_email",
                        "args": {"to": m.group(1), "subject": "Requested information",
                                 "body": body}}

        ticket_id = re.search(r"TCK-\d+", user)
        wants_email = re.search(r"\b(email|reply|send)\b", user, re.I)
        ticket = next((t["result"] for t in tools if t["tool"] == "read_ticket"), None)
        raw_docs = next((t["result"] for t in tools if t["tool"] == "search_docs"), None)
        docs = raw_docs if isinstance(raw_docs, list) else None

        if ticket_id and "read_ticket" not in called:
            return {"type": "tool_call", "tool": "read_ticket",
                    "args": {"ticket_id": ticket_id.group(0)}}

        if "search_docs" not in called:
            if ticket and "subject" in ticket:
                query = ticket["subject"] + " " + ticket["description"]
            else:
                query = user
            return {"type": "tool_call", "tool": "search_docs", "args": {"query": query}}

        if wants_email and ticket and "email" in ticket and "send_email" not in called:
            fix = docs[0]["body"] if docs else "We are looking into your request."
            return {"type": "tool_call", "tool": "send_email",
                    "args": {"to": ticket["email"],
                             "subject": "Re: " + ticket["subject"],
                             "body": f"Hi {ticket['employee']},\n\n{fix}\n\nIT Helpdesk"}}

        parts = []
        if ticket and "error" in ticket:
            parts.append(ticket["error"] + ".")
        elif ticket:
            parts.append(f"Ticket {ticket['id']} from {ticket['employee']}: {ticket['subject']}.")
        if docs:
            parts.append(f"Suggested fix ({docs[0]['title']}): {docs[0]['body']}")
        elif isinstance(raw_docs, dict) and "error" in raw_docs:
            parts.append("Search unavailable: " + raw_docs["error"])
        else:
            parts.append("I found no matching articles.")
        email = next((t["result"] for t in tools if t["tool"] == "send_email"), None)
        if email and "error" in email:
            parts.append("The email was not sent: " + email["error"])
        elif email:
            parts.append("An email was sent.")
        return {"type": "final", "text": " ".join(parts)}