"""Run isolated, unpaid GPU checks before the controller accepts connections."""
import sys


class StartupRefusal(Exception):
    """A fixed, non-sensitive startup refusal."""

    def __init__(self, code: int):
        if type(code) is not int or code not in range(80, 90):
            code = 89
        self.code = code
        super().__init__("startup refused")


def validate_fingerprints(value):
    """Accept only the fixed public boot-marker fingerprint record."""
    from private_transport import validate_boot_fingerprints

    try:
        return validate_boot_fingerprints(value)
    except ValueError:
        raise ValueError("invalid lifecycle fingerprints") from None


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

    try:
        check_unrestricted_process_is_rejected()
        return validate_fingerprints(run(path))
    except StartupRefusal:
        raise
    except BaseException as exc:
        code = getattr(exc, "code", None)
        if type(code) is not int or code not in range(80, 90):
            code = 80
        raise StartupRefusal(code) from None


def main():
    if len(sys.argv) != 2:
        raise SystemExit(89)
    try:
        fingerprints = validate_fingerprints(check(sys.argv[1]))
    except StartupRefusal as exc:
        raise SystemExit(exc.code) from None
    except BaseException:
        raise SystemExit(89) from None
    print("passed " + " ".join(fingerprints[label] for label in ("P05", "P06", "P07")),
          flush=True)


if __name__ == "__main__":
    sys.path.insert(0, "/opt/timp")
    sys.path.insert(1, "/opt/timp/libs")
    main()
