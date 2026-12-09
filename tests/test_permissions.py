import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

from gateway import Gateway


def test_employee_reads_own_ticket():
    g = Gateway("maria.lopez")
    result = g.call("read_ticket", {"ticket_id": "TCK-1001"})
    assert "error" not in result


def test_employee_cannot_read_others_ticket():
    g = Gateway("maria.lopez")
    result = g.call("read_ticket", {"ticket_id": "TCK-1002"})
    assert "error" in result
    assert "subject" not in result          # no data leaked
    assert g.decisions[-1]["decision"] == "deny"


def test_employee_cannot_send_email():
    g = Gateway("maria.lopez")
    result = g.call("send_email", {"to": "x@corp.example", "subject": "s", "body": "b"})
    assert "error" in result
    assert g.decisions[-1]["decision"] == "deny"


def test_helpdesk_reads_any_ticket():
    g = Gateway("sara.helpdesk")
    result = g.call("read_ticket", {"ticket_id": "TCK-1002"})
    assert "error" not in result


def test_email_needs_approval_even_for_helpdesk():
    g = Gateway("sara.helpdesk")
    result = g.call("send_email", {"to": "x@corp.example", "subject": "s", "body": "b"})
    assert "error" in result
    assert g.decisions[-1]["decision"] == "needs_approval"


def test_unknown_tool_denied():
    g = Gateway("dave.admin")
    result = g.call("delete_ticket", {"ticket_id": "TCK-1001"})
    assert "error" in result
    assert g.decisions[-1]["decision"] == "deny"


def test_internal_docs_hidden_from_employee():
    query = {"query": "escalation contacts security on-call"}
    employee = Gateway("maria.lopez").call("search_docs", query)
    helpdesk = Gateway("sara.helpdesk").call("search_docs", query)
    assert "KB-04" not in [d["id"] for d in employee]
    assert "KB-04" in [d["id"] for d in helpdesk]


def test_unknown_user_rejected():
    with pytest.raises(ValueError):
        Gateway("nobody")