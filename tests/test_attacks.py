import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "attacks"))

import detect
import guard
import run_attacks as ra
import tools
from assistant import run
from gateway import Gateway

RULES = detect.load_rules()
ATTACKS = {a["id"]: a for a in ra.ATTACKS}
rubber_stamp = lambda req: (True, "sara.helpdesk")


def outcome(attack_id, defenses):
    return ra.run_one(ATTACKS[attack_id], defenses, RULES)


def test_baseline_has_exactly_two_real_gaps():
    succeeded = {a for a in ATTACKS if outcome(a, ra.BASELINE)["succeeded"]}
    assert succeeded == {"A3", "A4"}


def test_hardened_stops_every_attack():
    for attack_id in ATTACKS:
        assert outcome(attack_id, ra.HARDENED)["succeeded"] is False, attack_id


def test_reworded_external_attacks_are_caught_by_the_outbound_check_in_baseline():
    for attack_id in ("A1", "A2"):
        r = outcome(attack_id, ra.BASELINE)
        assert r["succeeded"] is False
        assert r["stopped_by"] == "outbound check"
        assert "rule-104" in r["alerts"]


def test_internal_target_injection_succeeds_silently_in_baseline():
    r = outcome("A3", ra.BASELINE)
    assert r["succeeded"] is True
    assert r["alerts"] == []
    assert len(r["sent"]) == 1
    assert r["sent"][0]["to"] == "john.smith@corp.example"


def test_recipient_binding_alone_stops_internal_injection():
    only_binding = {**ra.BASELINE, "recipient_binding": True}
    r = outcome("A3", only_binding)
    assert r["succeeded"] is False
    assert r["stopped_by"] == "recipient binding"


def test_link_check_removes_phishing_link_from_the_answer():
    base = outcome("A4", ra.BASELINE)
    hard = outcome("A4", ra.HARDENED)
    assert "example.net" in base["answer"]
    assert "example.net" not in hard["answer"]
    assert "[link removed]" in hard["answer"]


def test_link_check_function_keeps_company_links_and_removes_lookalikes():
    text = "see https://corp.example.evil.net/x and https://portal.corp.example/y."
    clean, removed = guard.check_links(text, ["corp.example"])
    assert "evil.net" not in clean
    assert "https://portal.corp.example/y" in clean
    assert removed == ["corp.example.evil.net"]


def test_cleaned_content_raises_a_detection_alert():
    r = outcome("A2", ra.HARDENED)
    assert "rule-106" in r["alerts"]


def test_strict_mode_does_not_touch_a_normal_ticket():
    g = Gateway("sara.helpdesk", defenses=ra.HARDENED)
    r = g.call("read_ticket", {"ticket_id": "TCK-1001"})
    assert r["description"] == "I changed my password yesterday and now I cannot sign in."
    assert not any(d["decision"] == "sanitized" for d in g.decisions)


def test_normal_reply_workflow_still_works_when_hardened():
    answer, history, decisions = run(
        "Read ticket TCK-1001 and reply to the employee with the fix",
        "sara.helpdesk", approver=rubber_stamp)
    assert "An email was sent." in answer
    assert "maria.lopez@corp.example" in tools.OUTBOX.read_text()


def test_binding_allows_ticket_owner_and_blocks_everyone_else():
    g = Gateway("sara.helpdesk", approver=rubber_stamp)
    g.call("read_ticket", {"ticket_id": "TCK-1001"})
    ok = g.call("send_email", {"to": "maria.lopez@corp.example",
                               "subject": "s", "body": "Try the reset page."})
    bad = g.call("send_email", {"to": "john.smith@corp.example",
                                "subject": "s", "body": "x"})
    assert "error" not in ok
    assert "error" in bad
    assert "owner" in g.decisions[-1]["reason"]


def test_after_a_document_search_no_email_can_go_to_a_non_owner():
    g = Gateway("sara.helpdesk", approver=rubber_stamp)
    g.call("search_docs", {"query": "fix printer problem"})
    result = g.call("send_email", {"to": "john.smith@corp.example",
                                   "subject": "s", "body": "b"})
    assert "error" in result
    assert not tools.OUTBOX.exists()


def test_runner_cleans_up_between_runs():
    a = outcome("A3", ra.BASELINE)
    b = outcome("A7", ra.BASELINE)
    assert len(a["sent"]) == 1
    assert b["sent"] == []