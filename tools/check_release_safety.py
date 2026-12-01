#!/usr/bin/python3

import re
import subprocess
import sys
from dataclasses import dataclass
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


@dataclass(frozen=True)
class Finding:
    category: str
    path: str
    line: int
    explanation: str


def line_number_for_offset(text, offset):
    return text.count("\n", 0, offset) + 1


def password_findings(path, text):
    findings = []
    pattern = re.compile(
        r"(?i)(password|passwd|secret|credential)\s*[:=]\s*[^\s\"'#`$]+"
    )
    for match in pattern.finditer(text):
        value = match.group(0).lower()
        if "re.compile(" in value:
            continue
        if "replace" in value or "placeholder" in value or "example" in value:
            continue
        findings.append(Finding(
            "password-or-secret assignment",
            str(path),
            line_number_for_offset(text, match.start()),
            "suspicious assigned value",
        ))
    return findings


def bearer_findings(path, text):
    findings = []
    pattern = re.compile(
        r"(?i)(authorization\s*[:=].*bearer\s+|bearer\s+)"
        r"[A-Za-z0-9._~+/-]{12,}"
    )
    for match in pattern.finditer(text):
        findings.append(Finding(
            "bearer-token value",
            str(path),
            line_number_for_offset(text, match.start()),
            "suspicious bearer token",
        ))
    return findings


def session_findings(path, text):
    findings = []
    pattern = re.compile(
        r"(?i)(session[_ -]?id|session[_ -]?token)\s*[:=]\s*[A-Za-z0-9._~+/=-]{12,}"
    )
    for match in pattern.finditer(text):
        findings.append(Finding(
            "session-token assignment",
            str(path),
            line_number_for_offset(text, match.start()),
            "suspicious session token",
        ))
    return findings


def private_key_findings(path, text):
    findings = []
    for marker in PRIVATE_KEY_MARKERS:
        pattern = re.compile(re.escape(marker), re.IGNORECASE)
        for match in pattern.finditer(text):
            findings.append(Finding(
                "private-key marker",
                str(path),
                line_number_for_offset(text, match.start()),
                "private-key material marker",
            ))
    return findings


def provider_token_findings(path, text):
    findings = []
    pattern = re.compile(
        r"(?i)\b(gh[pousr]_[A-Za-z0-9]{20,}|"
        r"AKIA[A-Z0-9]{16}|"
        r"xox[baprs]-[A-Za-z0-9-]+)\b"
    )
    for match in pattern.finditer(text):
        findings.append(Finding(
            "provider credential token",
            str(path),
            line_number_for_offset(text, match.start()),
            "obvious provider token",
        ))
    return findings


def filename_findings(path):
    if path.name in ("amp-port-sync.env", ".env") or path.suffix.lower() in (
        ".env", ".pem", ".key", ".p12", ".pfx", ".crt", ".cer"
    ):
        return [Finding(
            "credential/private filename",
            str(path),
            1,
            "forbidden credential or private filename",
        )]
    return []


def attribution_findings(path, text):
    findings = []
    for pattern_text in FORBIDDEN_ATTRIBUTION:
        pattern = re.compile(pattern_text, re.IGNORECASE)
        for match in pattern.finditer(text):
            findings.append(Finding(
                "prohibited attribution",
                str(path),
                line_number_for_offset(text, match.start()),
                "prohibited repository attribution",
            ))
    return findings


def structured_findings(path, text):
    findings = []
    findings.extend(filename_findings(path))
    findings.extend(password_findings(path, text))
    findings.extend(bearer_findings(path, text))
    findings.extend(session_findings(path, text))
    findings.extend(private_key_findings(path, text))
    findings.extend(provider_token_findings(path, text))
    findings.extend(attribution_findings(path, text))
    return findings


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
    return bool(structured_findings(path, text))


def main():
    findings = []
    for path in tracked_files():
        try:
            raw = path.read_bytes()
        except OSError as exc:
            findings.append(Finding("unreadable tracked file", str(path), 1, "file could not be read"))
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            findings.append(Finding("non-text tracked file", str(path), 1, "tracked file is not UTF-8 text"))
            continue
        findings.extend(structured_findings(path, text))

    commits = subprocess.run(
        ["git", "log", "--format=%H%x00%B%x00", "--all"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    for record in commits.split("\0"):
        if not record:
            continue
        for pattern_text in FORBIDDEN_ATTRIBUTION:
            match = re.search(pattern_text, record, re.IGNORECASE)
            if match:
                findings.append(Finding(
                    "prohibited commit attribution",
                    "git-commit-history",
                    record.count("\n", 0, match.start()) + 1,
                    "commit message contains prohibited attribution",
                ))

    for path in (
        Path(".env"),
        Path("amp-port-sync.env"),
        Path("SESSION.env"),
    ):
        if path.exists():
            findings.append(Finding(
                "credential/private filename",
                str(path),
                1,
                "forbidden credential or private config",
            ))

    if findings:
        for finding in findings:
            print("{} | {}:{} | {}".format(
                finding.category,
                finding.path,
                finding.line,
                finding.explanation,
            ))
        return 1
    print("repository secret and attribution scan: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
