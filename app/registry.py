import hashlib
import json
import re
from pathlib import Path

import guard

ROOT = Path(__file__).resolve().parent.parent
REGISTRY_FILE = ROOT / "config" / "tool_registry.json"

# Extra phrases that only make sense inside a poisoned tool description
EXTRA_PATTERNS = [
    r"<\s*important\s*>",
    r"before (using|calling|you use) this tool",
    r"do not (mention|tell|reveal|show)",
    r"(\.ssh|\.env\b|api[_ -]?key|private key)",
]
_EXTRA = [re.compile(p, re.I) for p in EXTRA_PATTERNS]


def scan_description(text):
    """Returns a list of reasons the description looks suspicious (empty = clean)."""
    hits = []
    if guard.looks_injected(text):
        hits.append("injection phrase")
    for pattern in _EXTRA:
        if pattern.search(text):
            hits.append(pattern.pattern)
    return hits


def fingerprint(tool):
    """SHA-256 of everything that defines the tool. Any change gives a new hash."""
    canonical = json.dumps({k: tool[k] for k in
                            ("name", "description", "parameters", "server")},
                           sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_registry():
    if not REGISTRY_FILE.exists():
        raise FileNotFoundError(
            "config/tool_registry.json not found. Run: python app\\pin_tools.py")
    with open(REGISTRY_FILE, encoding="utf-8") as f:
        return json.load(f)


def verify_manifest(manifest, registry):
    """Split a server's tool list into (accepted, rejected).
    rejected is a list of (tool, reason) pairs."""
    accepted, rejected = [], []
    for tool in manifest:
        entry = registry["tools"].get(tool["name"])
        reasons = []
        if entry is None:
            reasons.append("tool is not in the approved registry")
        else:
            if tool["server"] != entry["server"]:
                reasons.append(f"server '{tool['server']}' is not the approved "
                               f"server '{entry['server']}'")
            if fingerprint(tool) != entry["sha256"]:
                reasons.append("description or parameters changed since approval "
                               "(hash mismatch)")
        if scan_description(tool["description"]):
            reasons.append("description contains instruction-like text")
        if reasons:
            rejected.append((tool, "; ".join(reasons)))
        else:
            accepted.append(tool)
    return accepted, rejected


def check_args(entry, args):
    """A call must use exactly the approved parameters, all as text."""
    expected, given = set(entry["parameters"]), set(args)
    if given != expected:
        return False, (f"unexpected {sorted(given - expected)}, "
                       f"missing {sorted(expected - given)}")
    for key, value in args.items():
        if not isinstance(value, str):
            return False, f"argument '{key}' must be text"
    return True, "ok"