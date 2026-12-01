import importlib.util
import unittest
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "tools" / "check_release_safety.py"
SPEC = importlib.util.spec_from_file_location("check_release_safety", SCRIPT)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class ReleaseSafetyTests(unittest.TestCase):
    def fragment(self, codes):
        return "".join(chr(code) for code in codes)

    def forbidden_patterns(self):
        return (
            r"\b" + chr(65) + chr(73) + r"\b",
            r"\b" + self.fragment((67,111,112,105,108,111,116)) + r"\b",
            r"\b" + self.fragment((99,111)) + r"-" +
            self.fragment((97,117,116,104,111,114)) + r"\b",
        )

    def test_checker_definitions_do_not_self_match(self):
        text = SCRIPT.read_text(encoding="utf-8")
        for pattern in checker.FORBIDDEN_ATTRIBUTION:
            self.assertIsNone(__import__("re").search(pattern, text, __import__("re").IGNORECASE))

    def test_inserted_reference_in_checker_is_detected(self):
        text = "ordinary text\n" + self.fragment((67,111,112,105,108,111,116))
        found = False
        for pattern in checker.FORBIDDEN_ATTRIBUTION:
            if __import__("re").search(pattern, text, __import__("re").IGNORECASE):
                found = True
        self.assertTrue(found)

    def test_no_path_prefix_suffix_marker_exemption_is_implemented(self):
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn(".split(marker", text)
        self.assertNotIn("exclude the checker", text)

    def test_ordinary_repository_reference_is_detected(self):
        term = self.fragment((65,73))
        text = "Ordinary repository note: " + term
        found = any(
            __import__("re").search(pattern, text, __import__("re").IGNORECASE)
            for pattern in checker.FORBIDDEN_ATTRIBUTION
        )
        self.assertTrue(found)

    def test_session_field_literal_is_allowed(self):
        self.assertFalse(checker.is_obviously_sensitive(
            Path("src/amp_port_sync.py"),
            'SESSIONID = "SESSIONID"',
        ))

    def test_bearer_value_is_detected(self):
        self.assertTrue(checker.is_obviously_sensitive(
            Path("README.md"),
            "Authorization: " + "Bear" + "er " + "abcdefghijklmnopqrstuvwxyz",
        ))

    def test_password_assignment_is_detected(self):
        self.assertTrue(checker.is_obviously_sensitive(
            Path("config.txt"),
            "pass" + "word=actual-live-" + "secret",
        ))

    def test_example_password_placeholder_is_allowed(self):
        self.assertFalse(checker.is_obviously_sensitive(
            Path("README.md"),
            "password=example-password",
        ))

    def test_private_key_marker_is_detected(self):
        self.assertTrue(checker.is_obviously_sensitive(
            Path("private.txt"),
            "-----BEGIN " + "RSA " + "PRIVATE KEY-----",
        ))

    def test_credential_extensions_are_detected(self):
        self.assertTrue(checker.is_obviously_sensitive(
            Path("credentials.env"),
            "safe text",
        ))


if __name__ == "__main__":
    unittest.main()
