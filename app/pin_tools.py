import json
from datetime import date

import registry
from mcp_server import LEGIT_TOOLS

RISK = {"search_docs": "low", "read_ticket": "medium", "send_email": "high"}


def main():
    approved = {}
    for tool in LEGIT_TOOLS:
        hits = registry.scan_description(tool["description"])
        if hits:
            raise SystemExit(f"Refusing to approve {tool['name']}: {hits}")
        approved[tool["name"]] = {
            "server": tool["server"],
            "risk": RISK[tool["name"]],
            "parameters": tool["parameters"],
            "sha256": registry.fingerprint(tool),
        }
    out = {"approved_by": "dave.admin",
           "approved_on": date.today().isoformat(),
           "tools": approved}
    registry.REGISTRY_FILE.parent.mkdir(exist_ok=True)
    registry.REGISTRY_FILE.write_text(json.dumps(out, indent=2))
    print(f"Approved {len(approved)} tools -> {registry.REGISTRY_FILE}")
    for name, entry in approved.items():
        print(f"   {name:12} risk={entry['risk']:7} sha256={entry['sha256'][:16]}...")


if __name__ == "__main__":
    main()