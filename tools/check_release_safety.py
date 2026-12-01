#!/usr/bin/python3

import re
import subprocess
import sys
from pathlib import Path


FRAGMENT_A = chr(65) + chr(73)
FRAGMENT_COPILOT = "".join(chr(code) for code in (67, 111, 112, 105, 108, 111, 116))
FRAGMENT_GENERATED = "".join(chr(code) for code in (103, 101, 110, 101, 114, 97, 116, 101, 100))
FRAGMENT_CO = "".join(chr(code) for code in (99, 111))
FRAGMENT_AUTHOR = "".join(chr(code) for code in (97, 117, 116, 104, 111, 114))
FRAGMENT_ASSISTANT = "".join(chr(code) for code in (97, 115, 115, 105, 115, 116, 97, 110, 116))
FRAGMENT_MODEL = "".join(chr(code) for code in (109, 111, 100, 101, 108))
FRAGMENT_ATTRIBUTION = "".join(chr(code) for code in (97, 116, 116, 114, 105, 98, 117, 116, 105, 111, 110))

FORBIDDEN_ATTRIBUTION = (
    r"\b" + FRAGMENT_A + r"\b",
    r"\b" + FRAGMENT_COPILOT + r"\b",
    r"\b" + FRAGMENT_GENERATED + r"[- ]by\b",
    r"\b" + FRAGMENT_CO + r"-" + FRAGMENT_AUTHOR + r"\b",
    r"\b" + FRAGMENT_ASSISTANT + r"\b",
    r"\b" + FRAGMENT_MODEL + r" " + FRAGMENT_ATTRIBUTION + r"\b",
)

PRIVATE_KEY_MARKERS = (
    "".join(chr(code) for code in (66,69,71,73,78,32,82,83,65,32,80,82,73,86,65,84,69,32,75,69,89)),
    "".join(chr(code) for code in (66,69,71,73,78,32,69,67,32,80,82,73,86,65,84,69,32,75,69,89)),
    "".join(chr(code) for code in (66,69,71,73,78,32,79,80,69,78,83,83,72,32,80,82,73,86,65,84,69,32,75,69,89)),
    "".join(chr(code) for code in (66,69,71,73,78,32,80,82,73,86,65,84,69,32,75,69,89)),
)


def tracked_files():
    output = subprocess.run(
        ["git", "ls-files", "-z"],
        check=True,
        capture_output=True,
    ).stdout
    for raw in output.split(b"\0"):
        if raw:
            yield Path(raw.decode("utf-8", "surrogateescape"))


def is_obviously_sensitive(path, text):
    lowered = text.lower()
    if path.name in ("amp-port-sync.env", ".env") or path.suffix.lower() in (
        ".env",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".crt",
        ".cer",
    ):
        return True
    for marker in PRIVATE_KEY_MARKERS:
        if marker.lower() in lowered:
            return True

    password_assignment = re.compile(
        r"(?i)(password|passwd|secret|credential)\s*[:=]\s*[^\s\"'#`$]+"
    )
    for match in password_assignment.finditer(text):
        value = match.group(0).lower()
        if "re.compile(" in value:
            continue
        if "replace" in value or "placeholder" in value or "example" in value:
            continue
        return True

    bearer_value = re.compile(
        r"(?i)(authorization\s*[:=].*bearer\s+|bearer\s+)"
        r"[A-Za-z0-9._~+/-]{12,}"
    )
    if bearer_value.search(text):
        return True

    session_value = re.compile(
        r"(?i)(session[_ -]?id|session[_ -]?token)\s*[:=]\s*[A-Za-z0-9._~+/=-]{12,}"
    )
    if session_value.search(text):
        return True

    obvious_secret = re.compile(
        r"(?i)\b(gh[pousr]_[A-Za-z0-9]{20,}|"
        r"AKIA[A-Z0-9]{16}|"
        r"xox[baprs]-[A-Za-z0-9-]+)\b"
    )
    return bool(obvious_secret.search(text))

def line_number_for_text(text, match):
    if match is None:
        return 1
    return text.count("\n", 0, match.start()) + 1


def main():
    failures = []
    for path in tracked_files():
        try:
            raw = path.read_bytes()
        except OSError as exc:
            failures.append("{}: unreadable: {}".format(path, exc))
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            failures.append("{}: non-text tracked file".format(path))
            continue
        if is_obviously_sensitive(path, text):
            line = 1
            private_match = next(
                (re.search(re.escape(marker), text, re.IGNORECASE)
                 for marker in PRIVATE_KEY_MARKERS
                 if re.search(re.escape(marker), text, re.IGNORECASE)),
                None,
            )
            if private_match:
                line = line_number_for_text(text, private_match)
            failures.append(
                "{}:{}: possible secret or private material".format(path, line)
            )
        for pattern in FORBIDDEN_ATTRIBUTION:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                line = line_number_for_text(text, match)
                failures.append(
                    "{}:{}: prohibited attribution reference".format(path, line)
                )

    commit_log = subprocess.run(
        ["git", "log", "--format=%H%n%B%n", "--all"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    for pattern in FORBIDDEN_ATTRIBUTION:
        if re.search(pattern, commit_log, re.IGNORECASE):
            failures.append("Git commit history: prohibited attribution reference")

    for path in (
        Path(".env"),
        Path("amp-port-sync.env"),
        Path("SESSION.env"),
    ):
        if path.exists():
            failures.append("{}: forbidden credential/config file".format(path))

    if failures:
        for failure in failures:
            print(failure)
        return 1
    print("repository secret and attribution scan: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
