import importlib.util
import unittest
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "tools" / "check_release_safety.py"
SPEC = importlib.util.spec_from_file_location("check_release_safety", SCRIPT)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


def fragment(codes):
    return "".join(chr(code) for code in codes)


def rendered(finding):
    return "{} | {}:{} | {}".format(
        finding.category,
        finding.path,
        finding.line,
        finding.explanation,
    )


class StructuredFindingTests(unittest.TestCase):
    def test_line_one_password_finding(self):
        key = "pass" + "word"
        suspicious = "actual-live-" + "secret"
        text = key + "=" + suspicious + "\n"
        findings = checker.structured_findings(Path("config.txt"), text)
        matches = [item for item in findings if item.category == "password-or-secret assignment"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].path, "config.txt")
        self.assertEqual(matches[0].line, 1)
        self.assertIn("suspicious", matches[0].explanation)

    def test_middle_line_bearer_finding(self):
        text = "first\nAuthorization: Bearer " + ("a" * 24) + "\nlast\n"
        findings = checker.structured_findings(Path("auth.txt"), text)
        bearer = [item for item in findings if item.category == "bearer-token value"]
        self.assertEqual(len(bearer), 1)
        self.assertEqual(bearer[0].line, 2)

    def test_final_line_session_finding(self):
        text = "first\nsecond\nsession_id=" + ("b" * 24)
        findings = checker.structured_findings(Path("session.txt"), text)
        sessions = [item for item in findings if item.category == "session-token assignment"]
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0].line, 3)

    def test_multiple_findings_report_their_own_lines(self):
        key = "pass" + "word"
        text = (
            key + "=first-live-" + "value\n"
            "ordinary middle\n"
            "session_id=" + ("c" * 24) + "\n"
            "Authorization: Bearer " + ("d" * 24) + "\n"
        )
        findings = checker.structured_findings(Path("multiple.txt"), text)
        locations = sorted(
            (item.category, item.line)
            for item in findings
        )
        self.assertIn(("password-or-secret assignment", 1), locations)
        self.assertIn(("session-token assignment", 3), locations)
        self.assertIn(("bearer-token value", 4), locations)

    def test_private_key_marker_middle_line(self):
        marker = "-----BEGIN " + "RSA " + "PRIVATE KEY-----"
        text = "header\n" + marker + "\nfooter\n"
        findings = checker.structured_findings(Path("private.txt"), text)
        private = [item for item in findings if item.category == "private-key marker"]
        self.assertEqual(len(private), 1)
        self.assertEqual(private[0].line, 2)

    def test_provider_token_final_line(self):
        text = "notes\ngh" + "p_" + ("Z" * 24)
        findings = checker.structured_findings(Path("tokens.txt"), text)
        provider = [item for item in findings if item.category == "provider credential token"]
        self.assertEqual(len(provider), 1)
        self.assertEqual(provider[0].line, 2)

    def test_prohibited_attribution_middle_line(self):
        term = fragment((67, 111, 112, 105, 108, 111, 116))
        text = "header\n" + term + "\nfooter\n"
        findings = checker.structured_findings(Path("ordinary.md"), text)
        attribution = [item for item in findings if item.category == "prohibited attribution"]
        self.assertEqual(len(attribution), 1)
        self.assertEqual(attribution[0].line, 2)

    def test_forbidden_credential_filename(self):
        findings = checker.structured_findings(Path("credentials.env"), "safe text")
        filenames = [item for item in findings if item.category == "credential/private filename"]
        self.assertEqual(len(filenames), 1)
        self.assertEqual(filenames[0].line, 1)

    def test_output_never_contains_secret_values(self):
        password = "first-live-password"
        bearer = "B" * 24
        session = "S" * 24
        password_key = "pass" + "word"
        session_key = "session" + "_token"
        text = (
            password_key + "=" + password + "\n"
            + "Authorization: Bearer " + bearer + "\n"
            + session_key + "=" + session + "\n"
        )
        output = "\n".join(
            rendered(item)
            for item in checker.structured_findings(Path("secrets.txt"), text)
        )
        self.assertNotIn(password, output)
        self.assertNotIn(bearer, output)
        self.assertNotIn(session, output)

    def test_private_key_output_never_contains_marker_content(self):
        marker = "-----BEGIN " + "RSA " + "PRIVATE KEY-----"
        findings = checker.structured_findings(Path("private.txt"), marker)
        output = "\n".join(rendered(item) for item in findings)
        self.assertNotIn(marker, output)


class ScannerPolicyTests(unittest.TestCase):
    def test_checker_scans_its_complete_own_contents(self):
        text = SCRIPT.read_text(encoding="utf-8")
        checker.structured_findings(SCRIPT, text)
        source = text
        self.assertIn("def structured_findings", source)
        self.assertIn("def tracked_files", source)
        self.assertNotIn(".split(marker", source)
        self.assertNotIn("exclude the checker", source)

    def test_no_whole_file_prefix_suffix_or_marker_exemption(self):
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("attribution_text = text.split", text)
        self.assertNotIn("text = text[:", text)
        self.assertNotIn("text = text[", text)
        self.assertNotIn("path.as_posix()", text)
        self.assertNotIn("path ==", text)

    def test_actual_live_secret_is_rejected(self):
        key = "pass" + "word"
        suspicious = "actual-live-" + "secret"
        findings = checker.structured_findings(
            Path("config.txt"),
            key + "=" + suspicious,
        )
        self.assertTrue(any(
            item.category == "password-or-secret assignment"
            for item in findings
        ))

    def test_example_password_is_accepted(self):
        findings = checker.structured_findings(
            Path("README.md"),
            "password=example-password",
        )
        self.assertFalse(any(
            item.category == "password-or-secret assignment"
            for item in findings
        ))

    def test_session_field_literal_is_allowed(self):
        findings = checker.structured_findings(
            Path("src/amp_port_sync.py"),
            'SESSIONID = "SESSIONID"',
        )
        self.assertFalse(any(
            item.category == "session-token assignment"
            for item in findings
        ))

    def test_ordinary_tracked_file_attribution_is_detected(self):
        term = fragment((67, 111, 112, 105, 108, 111, 116))
        findings = checker.structured_findings(
            Path("README.md"),
            "Ordinary repository note: " + term,
        )
        self.assertTrue(any(
            item.category == "prohibited attribution"
            for item in findings
        ))


if __name__ == "__main__":
    unittest.main()
