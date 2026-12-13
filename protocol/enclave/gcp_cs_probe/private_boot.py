"""Run isolated, unpaid GPU checks before the controller accepts connections."""
import sys


def check_unrestricted_process_is_rejected():
    """P12. This supervisor can open a socket but must never get inference keys."""
    from private_compute import admit

    def unexpected_key_creation():
        raise RuntimeError("unrestricted process reached key creation")

    try:
        # Leave this process in its normal pre-isolation state. The production
        # admission check opens and closes an unconnected socket, sending nothing.
        admit(lambda: None, unexpected_key_creation)
    except RuntimeError as exc:
        if str(exc) == "socket allowed":
            return
        raise
    raise RuntimeError("unrestricted process admitted")


def check(path):
    from private_lifecycle_controls import run

    check_unrestricted_process_is_rejected()
    if run(path) != ["P05", "P06", "P07"]:
        raise RuntimeError("incomplete lifecycle controls")


if __name__ == "__main__":
    sys.path.insert(0, "/opt/timp")
    sys.path.insert(1, "/opt/timp/libs")
    if len(sys.argv) != 2:
        raise SystemExit(1)
    check(sys.argv[1])
    print("passed", flush=True)
