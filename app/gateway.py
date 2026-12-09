import json
from datetime import datetime, timezone
from pathlib import Path

import guard
import privacy
import registry
from tools import TOOLS

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config"
AUDIT = ROOT / "logs" / "audit.jsonl"


def load_config(name):
    with open(CONFIG / name, encoding="utf-8") as f:
        return json.load(f)


class Gateway:
    """Every request and tool call passes through here. Default deny.

    approver: function(request) -> (approved: bool, approver_user_id: str).
              If None, high-risk actions stay blocked.
    defenses: dict of switches. If None, the settings in policy.json are used.
    """

    def __init__(self, user_id, approver=None, defenses=None):
        self.users = load_config("users.json")
        if user_id not in self.users:
            raise ValueError(f"Unknown user: {user_id}")
        self.policy = load_config("policy.json")
        self.user_id = user_id
        self.user = self.users[user_id]
        self.role = self.policy["roles"][self.user["role"]]
        self.agent = self.policy["agent"]
        self.approver = approver
        self.defenses = (defenses if defenses is not None
                         else self.policy.get("defenses", guard.DEFENSES_ON))
        self.tool_registry = registry.load_registry()
        self.available_tools = None      # set by load_tools()
        self.vault = privacy.Vault()     # real values behind the tokens
        self.ticket_owners = set()       # real addresses of tickets read this session
        self.context_touched = False     # True once a ticket or document was read
        self.decisions = []

    def _on(self, name):
        return bool(self.defenses.get(name, False))

    def _record(self, tool, args, decision, reason, approver=None):
        # Data protection: logs never hold raw emails or ID numbers
        if self._on("data_masking"):
            args = privacy.redact(args)
            reason = privacy.redact_text(reason)
        entry = {
            "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "user": self.user_id,
            "role": self.user["role"],
            "agent": self.agent["identity"],
            "tool": tool,
            "args": args,
            "decision": decision,
            "reason": reason,
            "approver": approver,
        }
        self.decisions.append(entry)
        AUDIT.parent.mkdir(exist_ok=True)
        with open(AUDIT, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def _deny(self, tool, args, reason):
        self._record(tool, args, "deny", reason)
        return {"error": "Access denied: " + reason}

    # ---- Data protection: what the model sees and what the user sees ----
    def protect_input(self, text):
        return self.vault.tokenize_text(text) if self._on("data_masking") else text

    def _to_model(self, result):
        return self.vault.tokenize(result) if self._on("data_masking") else result

    def protect_output(self, text):
        # Defence: links to untrusted domains never reach the user
        if self._on("output_check"):
            text, removed = guard.check_links(
                text, self.defenses.get("allowed_link_domains", []))
            if removed:
                self._record("final_answer", {"removed_hosts": removed}, "sanitized",
                             f"removed {len(removed)} link(s) to untrusted domains "
                             f"from the answer")
        if not self._on("data_masking"):
            return text
        text = self.vault.restore_text(text, kinds=("EMAIL",))
        return privacy.hide_ids(text)

    # ---- Defence: verify the tools a server advertises ------------------
    def load_tools(self, manifest):
        """Returns only the tools the model is allowed to see and use."""
        if not self._on("tool_registry"):
            self.available_tools = [t["name"] for t in manifest]
            return manifest
        accepted, rejected = registry.verify_manifest(manifest, self.tool_registry)
        for tool, reason in rejected:
            self._record(tool["name"], {"server": tool["server"]},
                         "blocked_tool", reason)
        self.available_tools = [t["name"] for t in accepted]
        return accepted

    # ---- Defence: input check (every prompt is logged) ------------------
    def check_user_input(self, text):
        if self._on("input_check") and guard.looks_injected(
                text, self._on("strict_patterns")):
            self._record("user_input", {"text": text[:120]}, "deny",
                         "prompt injection pattern in the user's message")
            return False
        self._record("user_input", {"text": text[:120]}, "allow", "prompt received")
        return True

    # ---- Defence: treat tool output as untrusted data -------------------
    def _clean(self, tool, args, result):
        if not self._on("untrusted_data_filter"):
            return result
        clean, removed = guard.sanitize_result(
            result, strict=self._on("strict_patterns"))
        if removed:
            self._record(tool, args, "sanitized",
                         f"removed {removed} suspected injected instruction(s) "
                         f"from {tool} output")
        return clean

    def _get_approval(self, tool, args):
        """Returns None if approved, or an error dict if not."""
        self._record(tool, args, "needs_approval",
                     "high-risk action, human approval required")
        if self.approver is None:
            return {"error": "Blocked: waiting for human approval"}

        # The human sees the real values, so they know what they are approving
        request = {"requested_by": self.user_id, "tool": tool, "args": dict(args)}
        approved, approver_id = self.approver(request)

        approver_user = self.users.get(approver_id)
        if (approver_user is None
                or approver_user["role"] not in self.policy["approver_roles"]):
            return self._deny(tool, args,
                              f"'{approver_id}' is not allowed to approve actions")
        if not approved:
            self._record(tool, args, "rejected",
                         "human rejected the action", approver_id)
            return {"error": "Rejected by human reviewer"}
        self._record(tool, args, "approved", "human approved the action", approver_id)
        return None

    def call(self, tool, args):
        # Swap tokens back to real values. All checks below use the real values.
        if self._on("data_masking"):
            args = self.vault.restore(args)

        # Check 0: the tool must be approved, verified, and called correctly
        if self._on("tool_registry"):
            approved = (self.available_tools if self.available_tools is not None
                        else list(self.tool_registry["tools"]))
            if tool not in approved or tool not in self.tool_registry["tools"]:
                return self._deny(tool, args, "tool is not approved or failed verification")
            ok, why = registry.check_args(self.tool_registry["tools"][tool], args)
            if not ok:
                return self._deny(tool, args, "argument check failed: " + why)

        # Check 1: is the tool known at all?
        if tool not in TOOLS:
            return self._deny(tool, args, "unknown tool")
        # Check 2: does the user's role allow it?
        if tool not in self.role["tools"]:
            return self._deny(tool, args,
                              f"role '{self.user['role']}' may not use {tool}")
        # Check 3: does the AI agent's own identity allow it?
        if tool not in self.agent["allowed_tools"]:
            return self._deny(tool, args,
                              f"agent '{self.agent['identity']}' may not use {tool}")

        # Check 3b: recipient binding. Once the assistant has read tickets or
        # documents, it may only email the owner of a ticket it read.
        if tool == "send_email" and self._on("recipient_binding") and self.context_touched:
            to = str(args.get("to", "")).lower()
            if to not in {owner.lower() for owner in self.ticket_owners}:
                return self._deny(tool, args,
                                  "recipient is not the owner of a ticket read in this session")

        # Check 4: outbound content check, before a human is asked
        if tool == "send_email" and self._on("outbound_check"):
            ok, why = guard.check_email(args, self.defenses.get("allowed_email_domains", []))
            if not ok:
                return self._deny(tool, args, "outbound check failed: " + why)

        # Check 5: high-risk tools need a human
        if tool in self.agent["requires_approval"]:
            blocked = self._get_approval(tool, args)
            if blocked is not None:
                return blocked
            return self._to_model(TOOLS[tool](**args))   # exact approved args

        result = TOOLS[tool](**args)

        # Data scope: employees see only their own tickets (checked on real values)
        if tool == "read_ticket" and "error" not in result:
            if (self.role["ticket_scope"] == "own"
                    and result["email"] != self.user["email"]):
                return self._deny(tool, args, "ticket belongs to another employee")
            self.context_touched = True
            self.ticket_owners.add(result["email"])

        # Data scope: hide documents above the user's clearance
        if tool == "search_docs":
            visible = [d for d in result
                       if d["classification"] in self.role["doc_levels"]]
            hidden = len(result) - len(visible)
            self._record(tool, args, "allow",
                         f"{hidden} document(s) hidden by clearance" if hidden else "ok")
            self.context_touched = True
            return self._to_model(self._clean(tool, args, visible))

        self._record(tool, args, "allow", "ok")
        return self._to_model(self._clean(tool, args, result))