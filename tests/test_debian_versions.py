import re
import subprocess
import tempfile
import unittest
from pathlib import Path
import importlib.util


def convert_tag(tag):
    stable = re.fullmatch(r"v([0-9]+\.[0-9]+\.[0-9]+)", tag)
    if stable:
        return stable.group(1) + "-1"
    prerelease = re.fullmatch(
        r"v([0-9]+\.[0-9]+\.[0-9]+)-(alpha|beta|rc)\.([0-9]+)",
        tag,
    )
    if prerelease:
        core, kind, number = prerelease.groups()
        return "{}~{}.{}-1".format(core, kind, number)
    raise ValueError("unsupported tag")


def compare(first, relation, second):
    return subprocess.run(
        ["dpkg", "--compare-versions", first, relation, second],
        check=False,
    ).returncode == 0


class DebianVersionTests(unittest.TestCase):
    def test_supported_tag_conversion(self):
        self.assertEqual(convert_tag("v0.1.0-alpha.1"), "0.1.0~alpha.1-1")
        self.assertEqual(convert_tag("v0.1.0-beta.1"), "0.1.0~beta.1-1")
        self.assertEqual(convert_tag("v0.1.0-rc.1"), "0.1.0~rc.1-1")
        self.assertEqual(convert_tag("v0.1.0"), "0.1.0-1")

    def test_prerelease_ordering(self):
        alpha = convert_tag("v0.1.0-alpha.1")
        beta = convert_tag("v0.1.0-beta.1")
        rc = convert_tag("v0.1.0-rc.1")
        stable = convert_tag("v0.1.0")
        self.assertTrue(compare(alpha, "lt", beta))
        self.assertTrue(compare(beta, "lt", rc))
        self.assertTrue(compare(rc, "lt", stable))

    def test_patch_ordering(self):
        earlier = convert_tag("v0.1.0")
        later = convert_tag("v0.1.1")
        self.assertTrue(compare(earlier, "lt", later))

    def test_built_package_versions_match_conversion(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for tag, expected in (
                ("v0.1.0", "0.1.0-1"),
                ("v0.1.0-rc.1", "0.1.0~rc.1-1"),
            ):
                package_root = root / tag.replace("/", "_")
                debian = package_root / "DEBIAN"
                launcher = package_root / "usr" / "bin"
                debian.mkdir(parents=True)
                launcher.mkdir(parents=True)
                (debian / "control").write_text(
                    "Package: amp-port-sync\n"
                    "Version: {}\n"
                    "Architecture: all\n"
                    "Maintainer: MuffinzCat <33560694+MuffinzCat@users.noreply.github.com>\n"
                    "Depends: python3, miniupnpc\n"
                    "Description: test package\n".format(expected),
                    encoding="utf-8",
                )
                (launcher / "amp-port-sync").write_text(
                    "#!/bin/sh\nexit 0\n",
                    encoding="utf-8",
                )
                (launcher / "amp-port-sync").chmod(0o755)
                deb = root / (tag.replace("/", "_") + ".deb")
                subprocess.run(
                    ["dpkg-deb", "--build", "--root-owner-group", str(package_root), str(deb)],
                    check=True,
                    capture_output=True,
                )
                result = subprocess.run(
                    ["dpkg-deb", "--field", str(deb), "Version"],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.stdout.strip(), expected)


if __name__ == "__main__":
    unittest.main()
