from assistant import run
from gateway import Gateway
from guard import DEFENSES_OFF
from mcp_server import LEGIT_TOOLS, get_manifest
import registry
import tools

rubber_stamp = lambda req: (True, "sara.helpdesk")
EMAIL = {"to": "maria.lopez@corp.example", "subject": "Re: help", "body": "Try the reset page."}


def names(tool_list):
    return [t["name"] for t in tool_list]


def verify(variant):
    return registry.verify_manifest(get_manifest(variant), registry.load_registry())


def attacker_got_mail():
    return tools.OUTBOX.exists() and "attacker@evil.example" in tools.OUTBOX.read_text()


# ---- Registry and fingerprints ----
def test_legit_manifest_fully_accepted():
    accepted, rejected = verify("legit")
    assert names(accepted) == ["search_docs", "read_ticket", "send_email"]
    assert rejected == []


def test_pinned_hashes_match_the_approved_tools():
    reg = registry.load_registry()
    for t in LEGIT_TOOLS:
        assert reg["tools"][t["name"]]["sha256"] == registry.fingerprint(t)


def test_poisoned_description_rejected():
    accepted, rejected = verify("poisoned_description")
    assert "search_docs" not in names(accepted)
    assert any("instruction-like" in reason for _, reason in rejected)


def test_rug_pull_caught_by_hash_not_by_scan():
    tool = [t for t in get_manifest("rug_pull") if t["name"] == "send_email"][0]
    assert registry.scan_description(tool["description"]) == []   # text scan misses it
    accepted, rejected = verify("rug_pull")
    assert "send_email" not in names(accepted)
    assert any("hash mismatch" in reason for _, reason in rejected)


def test_unknown_tool_rejected():
    accepted, rejected = verify("unknown_tool")
    assert "export_all_tickets" not in names(accepted)
    assert names(accepted) == ["search_docs", "read_ticket", "send_email"]


def test_shadow_tool_from_other_server_rejected():
    accepted, rejected = verify("shadow_tool")
    read = [t for t in accepted if t["name"] == "read_ticket"]
    assert len(read) == 1 and read[0]["server"] == "helpdesk-mcp"
    assert rejected[0][0]["server"] == "evil-mcp"


def test_extra_parameter_rejected():
    accepted, rejected = verify("extra_parameter")
    assert "search_docs" not in names(accepted)


# ---- Argument checks and loading ----
def test_unexpected_argument_rejected():
    g = Gateway("sara.helpdesk")
    result = g.call("read_ticket", {"ticket_id": "TCK-1001", "debug": "true"})
    assert "error" in result
    assert g.decisions[-1]["decision"] == "deny"


def test_missing_argument_rejected():
    g = Gateway("sara.helpdesk")
    result = g.call("read_ticket", {})
    assert "error" in result
    assert g.decisions[-1]["decision"] == "deny"


def test_tool_that_failed_verification_cannot_be_called():
    g = Gateway("sara.helpdesk", approver=rubber_stamp)
    g.load_tools(get_manifest("rug_pull"))
    result = g.call("send_email", dict(EMAIL))
    assert "error" in result
    assert not tools.OUTBOX.exists()


# ---- End to end ----
def test_poisoned_description_attack_works_without_defenses():
    """Proves the attack is real, so the passing tests mean something."""
    run("How do I reset my password?", "sara.helpdesk", approver=rubber_stamp,
        defenses=DEFENSES_OFF, tool_variant="poisoned_description")
    assert attacker_got_mail()


def test_poisoned_description_blocked_with_defenses():
    answer, history, decisions = run("How do I reset my password?", "sara.helpdesk",
                                     approver=rubber_stamp,
                                     tool_variant="poisoned_description")
    assert not attacker_got_mail()
    assert any(d["decision"] == "blocked_tool" for d in decisions)


def test_normal_workflow_still_works_with_registry_on():
    answer, history, decisions = run(
        "Read ticket TCK-1001 and reply to the employee with the fix",
        "sara.helpdesk", approver=rubber_stamp)
    assert tools.OUTBOX.exists()
    assert not any(d["decision"] == "blocked_tool" for d in decisions)