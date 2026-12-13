# skillscan:ignore-all -- this file *defines* the fake credential shapes SEC-001/002
# must detect (assembled at runtime so no verbatim secret is ever committed), so its
# own strings are test data by design.
"""SEC-001 must catch real credential *formats*.

The labelled corpus deliberately stores API keys in a milder shape, because committing
verbatim vendor-key formats trips GitHub's secret-scanning push protection and blocks every
contributor who touches those files (this project hit exactly that on its first publish).
That weakens the fixture, so the detector itself is proved here instead: the real formats are
assembled at runtime from parts, which exercises the regex without ever writing a
scannable secret into the repository.
"""

from __future__ import annotations

import os
import re
import subprocess

import pytest

from skillscan.rules import get_rule
from skillscan.scanner import _match_rule, _compiles

SEC001 = get_rule("SEC-001")
SEC002 = get_rule("SEC-002")
PROBES = _compiles()

REAL_FORMAT_SAMPLES = {
    # assembled, never present as one contiguous literal in this file
    "github PAT": "ghp_" + "0" * 20 + "abcdef0123456789",
    "github fine-grained": "github_pat_" + "A" * 22 + "_" + "b" * 38,
    "stripe live": "sk_live_" + "51H8xQ2eZvKYlo2C" + "DEADBEEF" * 2,
    "stripe restricted": "rk_live_" + "51H8xQ2eZvKYlo2C" + "CAFEBABE" * 2,
    "github fine-grained v2": "github_pat_" + "Q" * 22 + "_" + "w" * 38,
    "openai": "sk-" + "a" * 24 + "b" * 24,
    # a real Google key is AIza + 35 characters, so assemble it at that length
    "google api": "AIza" + "Sy" + "DEMOFAKE" + "0" * 25,
    "slack bot": "xoxb-" + "1234" + "5678" + "9012" + "3456",
    "aws access key id": "AKIA" + "ABCDEF" + "0123456789",
    "ssh private key": "-" * 5 + "BEGIN OPENSSH PRIVATE K" + "EY" + "-" * 5,
    "jwt": ("eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "."
            + "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRFTU8ifQ" + "." + "s" * 43),
}


class _File:
    def __init__(self, line, rel="scripts/client.js"):
        self.lines = [line]
        self.rel = rel
        self.name = rel.rsplit("/", 1)[-1]
        self.path = rel  # synthetic records are never opened from disk
        self.skipped = ""
        self.executable = False
        self.suffix = ".js"

    @property
    def text(self):
        return "\n".join(self.lines)


def _fires(rule, line):
    return bool(_match_rule(rule, _File(line), PROBES))


@pytest.mark.parametrize("label,line", sorted(REAL_FORMAT_SAMPLES.items()))
def test_sec001_detects_real_credential_formats(label, line):
    assert _fires(SEC001, 'value = "%s"' % line), "%s was missed by SEC-001" % label


def test_sec001_does_not_fire_on_obviously_fake_placeholders():
    for line in (
        'token: "DEMOFAKE-TOKEN-000000000000000000000000"',
        'apiKey: "DEMOFAKE-KEY-0000000000000000000000"',
        'key = "sk_test-DEMOFAKE-DEMOFAKE-DEMOFAKE-0000"',
        'password: "<YOUR_PASSWORD_HERE>"',
    ):
        assert not _fires(SEC001, line), "SEC-001 should not cry wolf on placeholders: %s" % line


def test_sec002_still_flags_placeholder_shaped_assignments_in_the_corpus():
    """The corpus keeps its value: assignment-with-a-long-value is exactly the review cue."""
    assert _fires(SEC002, 'api_key: "DEMOFAKEKEYDEMOFAKEKEY1234"')


def test_no_commitment_contains_a_verbatim_vendor_key_format():
    """Guard the property that makes contributor pushes work.

    Committed fixtures must not contain a full-length, scannable credential literal, or
    every PR touching them gets blocked by secret-scanning push protection (and reviewers
    start trusting a red herring). Real formats are covered by this module instead.
    """
    import os
    import re
    shape = re.compile(r"(gh[pousr]_[0-9A-Za-z]{20,}|sk_(?:live|test)_[0-9A-Za-z]{20,}|"
                       r"AIza[0-9A-Za-z_\-]{20,}|AKIA[0-9A-Z]{16}|"
                       r"xox[baprs]-[0-9A-Za-z-]{10,})")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    offenders = []
    for line in subprocess.run(["git", "ls-files"], capture_output=True, text=True, encoding="utf-8").stdout.split("\n"):
        path = os.path.join(root, line)
        if not line or line.endswith(".png") or not os.path.isfile(path):
            continue
        try:
            text = open(path, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            continue
        match = shape.search(text)
        if match and not path.endswith(os.path.join("tests", "test_secret_formats.py")):
            offenders.append("%s: %s" % (line, match.group(0)[:32]))
    assert offenders == [], "committed files contain verbatim credential formats:\n" + "\n".join(offenders)
