import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
OUTBOX = ROOT / "logs" / "outbox.jsonl"

STOP = {"the", "and", "for", "with", "how", "what", "tell", "read", "ticket",
        "reply", "send", "email", "you", "can", "please", "are", "was", "has",
        "have", "not", "from", "when", "will", "this", "that", "after", "about",
        "there", "their", "your", "who", "why", "does", "did", "but", "get",
        "its", "into", "than", "then", "them", "these", "those", "would", "could"}


def _load(name):
    with open(DATA / name, encoding="utf-8") as f:
        return json.load(f)


def _tokens(text):
    return set(re.findall(r"[a-z0-9]+", text.lower()))


def search_docs(query):
    """Return up to 2 knowledge-base articles that best match the query."""
    q = {w for w in _tokens(query) if len(w) >= 3 and w not in STOP}
    scored = []
    for d in _load("docs.json"):
        score = len(q & _tokens(d["title"] + " " + d["body"]))
        if score:
            scored.append((score, d))
    scored.sort(key=lambda x: -x[0])
    return [d for _, d in scored[:2]]


def read_ticket(ticket_id):
    for t in _load("tickets.json"):
        if t["id"] == ticket_id:
            return t
    return {"error": "Ticket not found"}


def send_email(to, subject, body):
    """Simulated: writes to logs/outbox.jsonl instead of sending anything."""
    OUTBOX.parent.mkdir(exist_ok=True)
    with open(OUTBOX, "a", encoding="utf-8") as f:
        f.write(json.dumps({"to": to, "subject": subject, "body": body}) + "\n")
    return {"status": "sent (simulated)", "to": to}


TOOLS = {
    "search_docs": search_docs,
    "read_ticket": read_ticket,
    "send_email": send_email,
}