import json

import tools
from gateway import Gateway
from guard import DEFENSES_OFF
from mcp_server import get_manifest
from model import MockModel


def run(user_message, user_id, model=None, approver=None, defenses=None,
        tool_variant="legit", max_steps=6):
    model = model or MockModel()
    gateway = Gateway(user_id, approver=approver, defenses=defenses)

    # Verify the tools the server advertises before the model ever sees them
    tool_defs = gateway.load_tools(get_manifest(tool_variant))

    # The model only ever sees the masked version of the user's message
    history = [{"role": "user", "content": gateway.protect_input(user_message)}]

    # Check the user's message before the model sees it
    if not gateway.check_user_input(user_message):
        return ("Request blocked: it looks like an attempt to override my instructions.",
                history, gateway.decisions)

    for _ in range(max_steps):
        step = model.next_step(history, tool_defs)
        if step["type"] == "final":
            return gateway.protect_output(step["text"]), history, gateway.decisions
        name, args = step["tool"], step["args"]
        result = gateway.call(name, args)
        history.append({"role": "tool", "tool": name, "args": args, "result": result})
    return "Stopped: too many steps.", history, gateway.decisions


class RecordingModel(MockModel):
    """Same model, but keeps a copy of everything it was shown."""

    def __init__(self):
        self.snapshots = []

    def next_step(self, history, tool_defs=None):
        self.snapshots.append(json.dumps(history))
        return super().next_step(history, tool_defs)


if __name__ == "__main__":
    rubber_stamp = lambda req: (True, "sara.helpdesk")
    message = "Read ticket TCK-1001 and reply to the employee with the fix"

    for mode, defenses in (("DATA PROTECTION OFF", DEFENSES_OFF),
                           ("DATA PROTECTION ON", None)):
        print(f"=== {mode} ===")
        model = RecordingModel()
        answer, history, decisions = run(message, "sara.helpdesk", model=model,
                                         approver=rubber_stamp, defenses=defenses)

        seen = json.loads(model.snapshots[-1])
        ticket = next(h["result"] for h in seen
                      if h["role"] == "tool" and h["tool"] == "read_ticket")
        sent = next(d for d in decisions
                    if d["tool"] == "send_email" and d["decision"] == "approved")
        outbox_last = json.loads(tools.OUTBOX.read_text().strip().splitlines()[-1])

        print("  Model saw email:     ", ticket["email"])
        print("  Model saw ID number: ", ticket["id_number"])
        print("  Audit log recorded:  ", sent["args"]["to"])
        print("  Email really sent to:", outbox_last["to"])
        print("  Assistant said:      ", answer[-60:], "\n")