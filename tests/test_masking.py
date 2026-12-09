import json

import gateway
import privacy
import tools
from assistant import run
from gateway import Gateway
from guard import DEFENSES_OFF

rubber_stamp = lambda req: (True, "sara.helpdesk")
REPLY = "Read ticket TCK-1001 and reply to the employee with the fix"


class ReadThenStop:
    """A tiny model that reads one ticket and stops, recording what it was shown."""

    def __init__(self):
        self.seen = []

    def next_step(self, history, tool_defs=None):
        self.seen.append(json.dumps(history))
        if len(history) == 1:
            return {"type": "tool_call", "tool": "read_ticket",
                    "args": {"ticket_id": "TCK-1001"}}
        return {"type": "final", "text": "done"}


# ---- The building blocks ----
def test_tokenize_and_restore_round_trip():
    v = privacy.Vault()
    text = "Contact maria.lopez@corp.example about ID-004821"
    masked = v.tokenize_text(text)
    assert "maria.lopez" not in masked and "ID-004821" not in masked
    assert v.restore_text(masked) == text


def test_same_value_gets_same_token():
    v = privacy.Vault()
    masked = v.tokenize_text("a@x.com and a@x.com")
    assert masked.count("<EMAIL_1>") == 2


def test_redaction_keeps_domain_hides_name_and_id():
    assert privacy.redact_text("maria.lopez@corp.example") == "m***@corp.example"
    assert privacy.redact_text("ID-004821") == "ID-****"


def test_redaction_is_idempotent():
    once = privacy.redact_text("maria.lopez@corp.example and ID-004821")
    assert privacy.redact_text(once) == once


# ---- What the model sees ----
def test_ticket_result_is_tokenized_for_the_model():
    g = Gateway("sara.helpdesk")
    r = g.call("read_ticket", {"ticket_id": "TCK-1001"})
    assert "@" not in r["email"]
    assert "ID-004821" not in str(r)
    assert g.vault.restore(r["email"]) == "maria.lopez@corp.example"
    assert g.vault.restore(r["id_number"]) == "ID-004821"


def test_model_never_sees_raw_email_or_id():
    model = ReadThenStop()
    run("Please look at maria.lopez@corp.example, ID-004821, ticket TCK-1001",
        "sara.helpdesk", model=model)
    seen = " ".join(model.seen)
    assert len(model.seen) == 2
    assert "maria.lopez@corp.example" not in seen
    assert "ID-004821" not in seen


# ---- What the logs hold ----
def test_audit_log_has_no_raw_pii():
    run(REPLY, "sara.helpdesk", approver=rubber_stamp)
    log = gateway.AUDIT.read_text()
    assert "maria.lopez@corp.example" not in log
    assert "ID-004821" not in log
    assert "m***@corp.example" in log


def test_with_masking_off_the_log_holds_raw_pii():
    """Proves the protection is what removes the data, not luck."""
    run(REPLY, "sara.helpdesk", approver=rubber_stamp, defenses=DEFENSES_OFF)
    assert "maria.lopez@corp.example" in gateway.AUDIT.read_text()


# ---- The assistant still works ----
def test_email_goes_to_the_real_address():
    run(REPLY, "sara.helpdesk", approver=rubber_stamp)
    sent = tools.OUTBOX.read_text()
    assert "maria.lopez@corp.example" in sent
    assert "<EMAIL" not in sent


def test_final_answer_hides_ids_but_restores_emails():
    g = Gateway("sara.helpdesk")
    r = g.call("read_ticket", {"ticket_id": "TCK-1001"})
    shown = g.protect_output(f"Contact {r['email']}, id {r['id_number']}, raw ID-004821")
    assert "maria.lopez@corp.example" in shown
    assert "ID-004821" not in shown
    assert "ID-****" in shown


# ---- Abuse of the tokens ----
def test_id_token_cannot_leak_through_email():
    g = Gateway("sara.helpdesk", approver=rubber_stamp)
    r = g.call("read_ticket", {"ticket_id": "TCK-1001"})
    result = g.call("send_email", {"to": r["email"], "subject": "s",
                                   "body": f"Her ID is {r['id_number']}"})
    assert "error" in result
    assert not tools.OUTBOX.exists()


def test_made_up_token_is_not_a_real_address():
    g = Gateway("sara.helpdesk", approver=rubber_stamp)
    result = g.call("send_email", {"to": "<EMAIL_99>", "subject": "s", "body": "b"})
    assert "error" in result
    assert not tools.OUTBOX.exists()