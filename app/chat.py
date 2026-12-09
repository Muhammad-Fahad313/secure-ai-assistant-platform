import sys

from assistant import run

APPROVER_ID = "sara.helpdesk"


def human_approver(request):
    print("\n  >>> APPROVAL NEEDED <<<")
    print(f"  Requested by: {request['requested_by']}")
    print(f"  Action:       {request['tool']}")
    for key, value in request["args"].items():
        print(f"  {key}: {value}")
    answer = input("  Approve this action? (y/n): ").strip().lower()
    return answer == "y", APPROVER_ID


if __name__ == "__main__":
    user = sys.argv[1] if len(sys.argv) > 1 else "sara.helpdesk"
    print(f"Chatting as {user}. Type 'quit' to exit.")
    while True:
        message = input("\nYou: ").strip()
        if message.lower() in ("quit", "exit"):
            break
        answer, history, decisions = run(message, user, approver=human_approver)
        for d in decisions:
            print(f"   [{d['decision'].upper():14}] {d['tool']:12} {d['reason']}")
        print("Assistant:", answer)