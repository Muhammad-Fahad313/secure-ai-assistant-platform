import re

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
ID_NUMBER = re.compile(r"\bID-\d{4,}\b")
ID_TOKEN = re.compile(r"<ID_\d+>")
ANY_TOKEN = re.compile(r"<(?:EMAIL|ID)_\d+>")


def _walk(obj, fn):
    """Apply fn to every string inside dicts, lists, and strings."""
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [_walk(item, fn) for item in obj]
    if isinstance(obj, dict):
        return {key: _walk(value, fn) for key, value in obj.items()}
    return obj


# ---------- Redaction (for logs): one way, nothing can be recovered ----------
def _hide_email(match):
    local, domain = match.group(0).split("@", 1)
    return local[:1] + "***@" + domain


def redact_text(text):
    text = EMAIL.sub(_hide_email, text)
    return ID_NUMBER.sub("ID-****", text)


def redact(obj):
    return _walk(obj, redact_text)


def hide_ids(text):
    """Used on final answers: ID numbers (raw or tokenized) never display."""
    text = ID_NUMBER.sub("ID-****", text)
    return ID_TOKEN.sub("ID-****", text)


# ---------- Tokenization (for the model): reversible, only inside the gateway ----------
class Vault:
    """Holds the real values for one session. Lives in memory only."""

    def __init__(self):
        self._token_of = {}
        self._real_of = {}
        self._count = {"EMAIL": 0, "ID": 0}

    def _swap(self, kind):
        def inner(match):
            real = match.group(0)
            if real not in self._token_of:
                self._count[kind] += 1
                token = f"<{kind}_{self._count[kind]}>"
                self._token_of[real] = token
                self._real_of[token] = real
            return self._token_of[real]
        return inner

    def tokenize_text(self, text):
        text = EMAIL.sub(self._swap("EMAIL"), text)
        return ID_NUMBER.sub(self._swap("ID"), text)

    def tokenize(self, obj):
        return _walk(obj, self.tokenize_text)

    def restore_text(self, text, kinds=("EMAIL", "ID")):
        def back(match):
            token = match.group(0)
            kind = token[1:token.index("_")]
            if kind in kinds:
                return self._real_of.get(token, token)
            return token
        return ANY_TOKEN.sub(back, text)

    def restore(self, obj, kinds=("EMAIL", "ID")):
        return _walk(obj, lambda text: self.restore_text(text, kinds))