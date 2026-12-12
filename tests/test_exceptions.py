import json
from datetime import date
from collections import Counter
from pathlib import Path
from unittest import TestCase

from ai_code_auditor.checks import Finding
from ai_code_auditor.exceptions import apply, policy
from ai_code_auditor.report import compare


class ExceptionsTests(TestCase):
    def finding(self):
        return Finding("PERF001", "src/a.py", 2, "run", "time.sleep", "anchor")

    def approval(self, f, expiry="2027-01-01"):
        return {"id": "test", "fingerprint": f.fingerprint, "owner": "Reviewer",
                "reason": "Controlled fixture with an explicit contract", "expires": expiry}

    def test_exact_waiver_retained_in_report(self):
        f = self.finding()
        new = list(compare([f], Counter()))
        rows = policy({"version": 1, "exceptions": [self.approval(f)]})
        status = apply([f], new, rows, date(2026, 12, 12))
        self.assertEqual(status[0]["state"], "active")
        self.assertFalse(new[0]["blocking"])
        self.assertEqual(new[0]["exception"], "test")

    def test_expired_existing_and_ambiguous_never_waive(self):
        f = self.finding()
        rows = policy({"version": 1, "exceptions": [self.approval(f, "2026-01-01")]})
        self.assertEqual(apply([f], [], rows, date(2026, 12, 12))[0]["state"], "expired")
        new = list(compare([f, f], Counter({f.fingerprint: 1})))
        self.assertEqual(apply([f, f], new, rows, date(2026, 12, 12))[0]["state"], "ambiguous")
        self.assertTrue(new[0]["blocking"])
        self.assertEqual(apply([], [], rows)[0]["state"], "unused")

    def test_missing_justification_and_duplicate_rejected(self):
        f = self.finding()
        row = self.approval(f)
        for rows in [[row, row], [dict(row, owner="")], [dict(row, expires="2027-02-31")]]:
            with self.assertRaises(ValueError):
                policy({"version": 1, "exceptions": rows})
