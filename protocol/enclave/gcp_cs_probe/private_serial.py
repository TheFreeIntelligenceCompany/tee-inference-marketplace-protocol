"""Review already-fetched Compute Engine serial-port responses offline.

The caller owns API authentication and collection. This module verifies the
scope and completeness of the supplied four-port snapshot, scans it with the
shared synthetic-marker scanner, and returns counts without serial contents.
"""

from collections.abc import Mapping
import base64
import binascii
import re
from urllib.parse import parse_qsl, quote, urlsplit

from private_log_scan import MarkerDetected, summarize


_MAX_PORT_BYTES = 1024 * 1024
_MAX_ESCAPED_CONTENT_CHARS = 4 * _MAX_PORT_BYTES
_MAX_INT64 = (1 << 63) - 1
_DECIMAL = re.compile(r"(?:0|[1-9][0-9]{0,18})\Z")
_BASE64_LINE = re.compile(r"[A-Za-z0-9+/_-]+={0,2}\Z")
_FIELDS = {"kind", "contents", "start", "next", "selfLink"}
_SELF_LINK_HOSTS = {"www.googleapis.com", "compute.googleapis.com"}
_C_ESCAPES = {"a", "b", "f", "n", "r", "t", "v", "\\", "'", '"', "?"}


def _component(value):
    if (not isinstance(value, str) or not value or value in (".", "..")
            or "/" in value or "\\" in value or not value.isprintable()):
        raise ValueError("serial response scope is invalid")
    return quote(value, safe="")


def _offset(value):
    if not isinstance(value, str) or not _DECIMAL.fullmatch(value):
        raise ValueError("serial response offset is invalid")
    result = int(value)
    if result > _MAX_INT64:
        raise ValueError("serial response offset is invalid")
    return result


def _unescape_contents(value):
    """Decode Google's documented CHexEscape representation to serial bytes."""
    decoded = bytearray()
    index = 0
    while index < len(value):
        if value[index] != "\\":
            decoded.extend(value[index].encode("utf-8"))
            if len(decoded) > _MAX_PORT_BYTES:
                raise ValueError("serial response contents are excessive")
            index += 1
            continue
        index += 1
        if index >= len(value):
            raise ValueError("serial response contents are invalid")
        escape = value[index]
        if escape in _C_ESCAPES:
            decoded.append({"a": 7, "b": 8, "f": 12, "n": 10, "r": 13,
                            "t": 9, "v": 11}.get(escape, ord(escape)))
            index += 1
        elif escape == "x":
            end = index + 1
            while end < len(value) and value[end] in "0123456789abcdefABCDEF":
                end += 1
            digits = value[index + 1:end]
            if not digits or int(digits, 16) > 255:
                raise ValueError("serial response contents are invalid")
            decoded.append(int(digits, 16))
            index = end
        elif escape in "01234567":
            end = index
            while end < min(index + 3, len(value)) and value[end] in "01234567":
                end += 1
            if int(value[index:end], 8) > 255:
                raise ValueError("serial response contents are invalid")
            decoded.append(int(value[index:end], 8))
            index = end
        elif escape in ("u", "U"):
            size = 4 if escape == "u" else 8
            digits = value[index + 1:index + 1 + size]
            if len(digits) != size or not re.fullmatch(r"[0-9a-fA-F]+", digits):
                raise ValueError("serial response contents are invalid")
            codepoint = int(digits, 16)
            if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                raise ValueError("serial response contents are invalid")
            decoded.extend(chr(codepoint).encode("utf-8"))
            index += size + 1
        else:
            raise ValueError("serial response contents are invalid")
        if len(decoded) > _MAX_PORT_BYTES:
            raise ValueError("serial response contents are excessive")
    return bytes(decoded)


def _scan_text_and_lines(value, fingerprints):
    if value.count("\n") + value.count("\r") > 10_000:
        raise ValueError("serial response contents are excessive")
    summarize([{"text": value}], fingerprints)
    if "\n" in value or "\r" in value:
        fragments = []
        for line in value.splitlines():
            if _BASE64_LINE.fullmatch(line):
                if len(line) >= 8:
                    fragments.append(line)
                elif fragments and _complete_base64("".join(fragments)):
                    summarize([{"lines": fragments}], fingerprints)
                    fragments = []
                elif fragments:
                    fragments.append(line)
            elif fragments:
                summarize([{"lines": fragments}], fingerprints)
                fragments = []
        if fragments:
            summarize([{"lines": fragments}], fingerprints)


def _complete_base64(value):
    if len(value) < 43 or len(value) > 4 * _MAX_PORT_BYTES:
        return False
    padded = value + "=" * ((-len(value)) % 4)
    try:
        base64.b64decode(padded, altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        return False
    return True


def _check_self_link(value, path, port):
    if not isinstance(value, str):
        raise ValueError("serial response scope is invalid")
    try:
        parsed = urlsplit(value)
        # Python 3.9 treats an absent query as one malformed field in strict mode.
        pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True) if parsed.query else []
        port_value = parsed.port
    except (ValueError, UnicodeError):
        raise ValueError("serial response scope is invalid") from None
    if (parsed.scheme != "https" or parsed.hostname not in _SELF_LINK_HOSTS
            or parsed.username is not None or parsed.password is not None
            or port_value not in (None, 443) or parsed.fragment
            # The GET endpoint is /serialPort. The returned selfLink on
            # Compute v1 uses /serialPortOutput without a port query.
            or parsed.path not in (path, path + "Output")):
        raise ValueError("serial response scope is invalid")
    query = {}
    for key, item in pairs:
        if key not in ("port", "start") or key in query:
            raise ValueError("serial response scope is invalid")
        query[key] = item
    if query and query not in ({"port": str(port)}, {"start": "0"},
                               {"port": str(port), "start": "0"}):
        raise ValueError("serial response scope is invalid")


def review_serial_ports(*, responses, project, zone, instance, fingerprints):
    """Review complete, authenticated response JSON for ports 1 through 4.

    ``responses`` maps integer port numbers to the corresponding REST response
    objects. It must be collected for the same scoped instance, with each
    request beginning at byte offset zero. No network access or authentication
    is performed here. A successful return contains only counts.
    """
    try:
        if not isinstance(responses, Mapping):
            raise ValueError
        if set(responses) != {1, 2, 3, 4} or any(type(key) is not int for key in responses):
            raise ValueError
        path = ("/compute/v1/projects/" + _component(project) + "/zones/"
                + _component(zone) + "/instances/" + _component(instance)
                + "/serialPort")
        output = {}
        decoded_output = {}
        total_bytes = 0
        for port in range(1, 5):
            response = responses[port]
            if not isinstance(response, Mapping) or set(response) != _FIELDS:
                raise ValueError
            if response["kind"] != "compute#serialPortOutput":
                raise ValueError
            _check_self_link(response["selfLink"], path, port)
            start = _offset(response["start"])
            next_offset = _offset(response["next"])
            if start != 0:
                raise ValueError
            contents = response["contents"]
            if not isinstance(contents, str) or len(contents) > _MAX_ESCAPED_CONTENT_CHARS:
                raise ValueError
            # Google documents contents as CHexEscape-encoded serial bytes;
            # one byte may be represented by four text characters ("\\xFF").
            byte_count = next_offset - start
            try:
                literal_bytes = contents.encode("utf-8")
            except UnicodeEncodeError:
                raise ValueError from None
            decoded = (literal_bytes if byte_count == len(literal_bytes)
                       else _unescape_contents(contents))
            if byte_count > _MAX_PORT_BYTES or byte_count != len(decoded):
                raise ValueError
            output[port] = contents
            decoded_output[port] = decoded
            total_bytes += byte_count
        if total_bytes == 0:
            raise ValueError

        for port, contents in output.items():
            decoded = decoded_output[port]
            decoded_text = decoded.decode("latin-1")
            _scan_text_and_lines(contents, fingerprints)
            _scan_text_and_lines(decoded_text, fingerprints)

        return {
            "ports": {str(port): {"bytes": _offset(responses[port]["next"])}
                      for port in range(1, 5)},
            "ports_with_output": sum(bool(contents) for contents in output.values()),
            "total_bytes": total_bytes,
            "matches": 0,
        }
    except MarkerDetected:
        raise MarkerDetected("serial-port export is incomplete, unapproved or contains a marker") from None
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, UnicodeError):
        raise ValueError("serial-port export is incomplete, unapproved or contains a marker") from None
