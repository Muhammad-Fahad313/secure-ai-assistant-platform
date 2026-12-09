import json
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
AUDIT_FILE = ROOT / "logs" / "audit.jsonl"
RULES_DIR = ROOT / "rules"
ALERT_FILE = ROOT / "alerts" / "alerts.json"


def load_events(path=None):
    events = []
    with open(path or AUDIT_FILE, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            e = json.loads(line)
            e["_t"] = datetime.strptime(e["time"], "%Y-%m-%dT%H:%M:%SZ")
            events.append(e)
    events.sort(key=lambda e: e["_t"])
    return events


def load_rules(rules_dir=None):
    rules = {}
    for path in sorted((rules_dir or RULES_DIR).glob("*.yml")):
        with open(path, encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        rules[rule["id"]] = rule
    return rules


def matches(event, selection):
    """Every key must match. 'field' = equals, 'field|contains' = substring,
    'field|startswith' = prefix. A list of values means any of them."""
    for key, expected in selection.items():
        field, _, modifier = key.partition("|")
        actual = event.get(field)
        if actual is None:
            return False
        text = str(actual).lower()
        options = expected if isinstance(expected, list) else [expected]
        options = [str(o).lower() for o in options]
        if modifier == "contains":
            ok = any(o in text for o in options)
        elif modifier == "startswith":
            ok = any(text.startswith(o) for o in options)
        else:
            ok = text in options
        if not ok:
            return False
    return True


def is_excluded(event, spec):
    if not spec:
        return False
    specs = spec if isinstance(spec, list) else [spec]
    return any(matches(event, s) for s in specs)


def split_tags(tags):
    atlas = [t[6:].upper() for t in tags if t.startswith("atlas.")]
    owasp = [t[6:].upper() for t in tags if t.startswith("owasp.")]
    attack = [t[7:].upper() for t in tags if t.startswith("attack.")]
    return atlas, owasp, attack


def make_alert(rule, group, burst):
    atlas, owasp, attack = split_tags(rule.get("tags", []))
    return {
        "rule_id": rule["id"],
        "title": rule["title"],
        "severity": rule["level"],
        "group_by": rule["detection"]["group_by"],
        "group": group,
        "count": len(burst),
        "users": sorted({e["user"] for e in burst}),
        "first_seen": burst[0]["time"],
        "last_seen": burst[-1]["time"],
        "reasons": sorted({e["reason"] for e in burst})[:3],
        "mitre_atlas": atlas,
        "owasp_llm": owasp,
        "mitre_attack": attack,
    }


def detect_rule(events, rule):
    d = rule["detection"]
    selected = [e for e in events
                if matches(e, d["selection"]) and not is_excluded(e, d.get("exclude"))]
    groups = defaultdict(list)
    for e in selected:
        groups[str(e.get(d["group_by"], "unknown"))].append(e)

    window = timedelta(minutes=d["window_minutes"])
    alerts = []
    for group, evs in groups.items():
        evs.sort(key=lambda e: e["_t"])
        i = 0
        while i < len(evs):
            j = i
            while j < len(evs) and evs[j]["_t"] - evs[i]["_t"] <= window:
                j += 1
            if j - i >= d["threshold"]:
                alerts.append(make_alert(rule, group, evs[i:j]))
                i = j          # skip past this burst so it alerts only once
            else:
                i += 1
    return alerts


def detect_all(events, rules):
    alerts = []
    for rule in rules.values():
        alerts.extend(detect_rule(events, rule))
    alerts.sort(key=lambda a: a["first_seen"])
    return alerts


def main():
    events = load_events()
    rules = load_rules()
    print(f"Loaded {len(events)} audit events and {len(rules)} rules\n")

    all_alerts = []
    for rule in rules.values():
        found = detect_rule(events, rule)
        all_alerts.extend(found)
        print(f"[{rule['level'].upper():8}] {rule['title']}: {len(found)} alert(s)")
        for a in found:
            print(f"    {a['group_by']}={a['group']}  events={a['count']}  "
                  f"{a['first_seen']} -> {a['last_seen']}")

    ALERT_FILE.parent.mkdir(exist_ok=True)
    ALERT_FILE.write_text(json.dumps(all_alerts, indent=2))
    print(f"\nSaved {len(all_alerts)} alerts to {ALERT_FILE}")


if __name__ == "__main__":
    main()