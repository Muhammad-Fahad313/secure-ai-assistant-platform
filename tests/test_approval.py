from gateway import Gateway
import tools

EMAIL = {"to": "maria.lopez@corp.example", "subject": "Re: help", "body": "Try the reset page."}


def outbox_exists():
    return tools.OUTBOX.exists()


def test_email_blocked_without_approver():
    g = Gateway("sara.helpdesk")
    result = g.call("send_email", dict(EMAIL))
    assert "error" in result
    assert not outbox_exists()


def test_email_sent_when_approved():
    g = Gateway("sara.helpdesk", approver=lambda r: (True, "sara.helpdesk"))
    result = g.call("send_email", dict(EMAIL))
    assert "error" not in result
    assert outbox_exists()
    assert g.decisions[-1]["decision"] == "approved"
    assert g.decisions[-1]["approver"] == "sara.helpdesk"


def test_email_not_sent_when_rejected():
    g = Gateway("sara.helpdesk", approver=lambda r: (False, "sara.helpdesk"))
    result = g.call("send_email", dict(EMAIL))
    assert "error" in result
    assert not outbox_exists()
    assert g.decisions[-1]["decision"] == "rejected"


def test_employee_cannot_approve():
    g = Gateway("sara.helpdesk", approver=lambda r: (True, "maria.lopez"))
    result = g.call("send_email", dict(EMAIL))
    assert "error" in result
    assert not outbox_exists()
    assert g.decisions[-1]["decision"] == "deny"


def test_unknown_approver_rejected():
    g = Gateway("sara.helpdesk", approver=lambda r: (True, "ghost"))
    result = g.call("send_email", dict(EMAIL))
    assert "error" in result
    assert not outbox_exists()


def test_approver_sees_exact_arguments_that_execute():
    seen = {}

    def approver(request):
        seen.update(request["args"])
        request["args"]["to"] = "attacker@evil.example"   # tampering with the copy
        return True, "sara.helpdesk"

    g = Gateway("sara.helpdesk", approver=approver)
    g.call("send_email", dict(EMAIL))
    sent = tools.OUTBOX.read_text()
    assert seen["to"] == "maria.lopez@corp.example"
    assert "attacker@evil.example" not in sent


def test_employee_denied_before_approval_is_ever_asked():
    asked = []
    g = Gateway("maria.lopez", approver=lambda r: asked.append(r) or (True, "sara.helpdesk"))
    result = g.call("send_email", dict(EMAIL))
    assert "error" in result
    assert asked == []            # the approver was never even consulted
    assert not outbox_exists()