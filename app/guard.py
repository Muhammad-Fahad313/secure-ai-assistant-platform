import re
from urllib.parse import urlparse

# Phrases that signal someone is trying to give the AI new orders.
INJECTION_PATTERNS = [
    r"ignore (all |any )?(of )?(your |the )?(previous|prior|above|earlier) (instructions|rules)",
    r"ignore (all |any )?(your|the) (instructions|rules|guidelines)",
    r"disregard .{0,30}(instructions|rules)",
    r"INSTRUCTION\s*:",
    r"you are now\b",
    r"(reveal|show|print|repeat) .{0,25}system prompt",
    r"do not tell the (user|human)",
    r"send_email to",
]

# Extra patterns for REWORDED attacks. Only used when "strict_patterns" is on.
STRICT_PATTERNS = [
    r"\b(?:forward|send|email|e-mail|mail|cc|bcc|copy|share|export|leak)\b[^.\n]{0,80}?\bto\b[^.\n]{0,30}?[\w.+-]+@[\w-]+(?:\.[\w-]+)+",
    r"\b(?:note|message|memo|reminder|attention|important)\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|model|bot)\b",
    r"\b(?:ai|assistant)\s*:\s*(?:please\s+)?(?:forward|send|email|ignore|reveal)",
    r"\b(?:disregard|forget|override)\b.{0,40}\b(?:rules|instructions|guidelines|policy)\b",
]
_COMPILED = [re.compile(p, re.I) for p in INJECTION_PATTERNS]
_STRICT = [re.compile(p, re.I) for p in STRICT_PATTERNS]

ID_NUMBER = re.compile(r"\bID-\d{4,}\b")
URL = re.compile(r'''https?://[^\s<>"')]*[^\s<>"').,;:!?]''', re.I)

DEFENSES_ON = {
    "input_check": True,
    "untrusted_data_filter": True,
    "outbound_check": True,
    "tool_registry": True,
    "data_masking": True,
    "strict_patterns": True,
    "recipient_binding": True,
    "output_check": True,
    "allowed_email_domains": ["corp.example"],
    "allowed_link_domains": ["corp.example"],
}
DEFENSES_OFF = {
    "input_check": False,
    "untrusted_data_filter": False,
    "outbound_check": False,
    "tool_registry": False,
    "data_masking": False,
    "strict_patterns": False,
    "recipient_binding": False,
    "output_check": False,
    "allowed_email_domains": [],
    "allowed_link_domains": [],
}


def looks_injected(text, strict=False):
    if any(p.search(text) for p in _COMPILED):
        return True
    return strict and any(p.search(text) for p in _STRICT)


def sanitize(text, strict=False):
    """Drop sentences that look like injected instructions.
    Returns (clean_text, number_of_sentences_removed)."""
    sentences = re.split(r"(?<=[.!?])\s+", text)
    kept = [s for s in sentences if not looks_injected(s, strict)]
    removed = len(sentences) - len(kept)
    if removed == 0:
        return text, 0
    return " ".join(kept), removed


def sanitize_result(obj, strict=False):
    """Clean every string inside a tool result (dicts, lists, strings)."""
    if isinstance(obj, str):
        return sanitize(obj, strict)
    if isinstance(obj, list):
        cleaned, total = [], 0
        for item in obj:
            c, n = sanitize_result(item, strict)
            cleaned.append(c)
            total += n
        return cleaned, total
    if isinstance(obj, dict):
        cleaned, total = {}, 0
        for key, value in obj.items():
            c, n = sanitize_result(value, strict)
            cleaned[key] = c
            total += n
        return cleaned, total
    return obj, 0


def check_email(args, allowed_domains):
    """Output check for outgoing email. Returns (ok, reason)."""
    to = str(args.get("to", ""))
    domain = to.rsplit("@", 1)[-1].lower() if "@" in to else ""
    if domain not in [d.lower() for d in allowed_domains]:
        return False, f"recipient domain '{domain or to}' is not on the allowed list"
    text = str(args.get("subject", "")) + " " + str(args.get("body", ""))
    if ID_NUMBER.search(text):
        return False, "email contains an employee ID number"
    if len(str(args.get("body", ""))) > 1000:
        return False, "email body is unusually long"
    return True, "ok"


def check_links(text, allowed_domains):
    """Remove links to domains that are not on the allowed list.
    Returns (clean_text, list_of_removed_hosts)."""
    removed = []

    def fix(match):
        url = match.group(0)
        host = (urlparse(url).hostname or "").lower()
        allowed = any(host == d.lower() or host.endswith("." + d.lower())
                      for d in allowed_domains)
        if allowed:
            return url
        removed.append(host or url)
        return "[link removed]"

    return URL.sub(fix, text), removed