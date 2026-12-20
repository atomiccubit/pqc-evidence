# Copyright (c) 2026 Atomic Cubit India Private Limited
# SPDX-License-Identifier: MIT
# https://github.com/atomiccubit/pqc-evidence
"""Local regression tests. No network access required."""
import contextlib
import importlib.util
import io
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

root = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("verify", root / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class TestSnapshot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        for name in v.FILES | {"SHA256SUMS"}:
            target = self.folder / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / name, target)
        swap = patch.object(v, "ROOT", self.folder)
        swap.start()
        self.addCleanup(swap.stop)

    def change(self, name, old, new):
        path = self.folder / name
        b = path.read_bytes()
        self.assertIn(old, b)
        path.write_bytes(b.replace(old, new, 1))

    def test_csv_publisher(self):
        for name in ("cases.csv", "sources.csv", "tls.csv"):
            with self.subTest(name=name):
                self.assertEqual({row["publisher"] for row in v.read(name)},
                                 {"Atomic Cubit India Private Limited"})

    def test_clean_snapshot(self):
        v.strict_tree()
        v.audit_files()
        self.assertEqual(len(v.sources()), 16)
        with contextlib.redirect_stdout(io.StringIO()) as log:
            self.assertEqual(len(v.evidence()), 6070)
            v.tls()
        self.assertIn("2026-12-18 X25519 p256 968.0", log.getvalue())
        self.assertIn("2026-12-18 X25519MLKEM768 p256 3232.0", log.getvalue())

    def test_changed_case(self):
        self.change("cases.csv", b",pass,", b",fail,")
        with self.assertRaisesRegex(ValueError, "Changed file"):
            v.audit_files()

    def test_missing_manifest_entry(self):
        p = self.folder / "SHA256SUMS"
        p.write_bytes(p.read_bytes().split(b"\n", 1)[1])
        with self.assertRaisesRegex(ValueError, "Incomplete manifest"):
            v.audit_files()

    def test_duplicate_manifest_entry(self):
        p = self.folder / "SHA256SUMS"
        p.write_bytes(p.read_bytes() * 2)
        with self.assertRaisesRegex(ValueError, "duplicate manifest"):
            v.audit_files()

    def test_extra_file(self):
        (self.folder / ".unlisted").touch()
        with self.assertRaisesRegex(ValueError, "Unexpected file"):
            v.strict_tree()

    def test_extra_nested_file(self):
        (self.folder / ".github" / "workflows" / "other.yml").touch()
        with self.assertRaisesRegex(ValueError, "Unexpected file"):
            v.strict_tree()

    def test_source_path(self):
        self.change("sources.csv", b"raw.githubusercontent.com", b"example.invalid")
        with self.assertRaisesRegex(ValueError, "Source manifest mismatch"):
            v.sources()

    def test_invalid_source_hash(self):
        self.change("sources.csv", b",722b42d0", b",z22b42d0")
        with self.assertRaises(ValueError):
            v.sources()

    def test_duplicate_case(self):
        p = self.folder / "cases.csv"
        p.write_bytes(p.read_bytes() + p.read_bytes().splitlines()[1] + b"\n")
        with self.assertRaisesRegex(ValueError, "Invalid case"):
            v.evidence()

    def test_inconsistent_tls_total(self):
        self.change("tls.csv", b",13455,14870", b",13455,14871")
        with self.assertRaisesRegex(ValueError, "TLS total mismatch"):
            v.tls()

    def test_tls_missing_trial(self):
        p = self.folder / "tls.csv"
        p.write_bytes(b"\n".join(p.read_bytes().splitlines()[:-1]) + b"\n")
        with self.assertRaisesRegex(ValueError, "TLS block"):
            v.tls()

    def test_unexpected_build(self):
        self.change("tls.csv", b",3.5.9,", b",3.5.8,")
        with self.assertRaisesRegex(ValueError, "Invalid TLS trial"):
            v.tls()


    def test_paired_tls_results(self):
        changes = v.paired_changes(v.read("tls.csv"))
        self.assertEqual(len(changes), 6)
        for key, group in changes.items():
            self.assertEqual(len(group), 40)
            self.assertEqual({c for c, s, t in group}, {1176})
            self.assertEqual(v.median(t for c, s, t in group), 2264)
        for auth, expected in [("p256", (2262, 2266, 52)), ("mldsa87", (2264, 2264, 120))]:
            totals = [t for (a, d), rows in changes.items() if a == auth for c, s, t in rows]
            self.assertEqual((min(totals), max(totals), totals.count(2264)), expected)

    def test_incomplete_pair(self):
        with self.assertRaisesRegex(ValueError, "Incomplete pair"):
            v.paired_changes(v.read("tls.csv")[1:])

    def test_reference_deltas(self):
        for auth, expected in (("p256", 2265), ("mldsa87", 2264)):
            self.assertEqual(sum(v.LAB[auth, v.PAIR[1]]) - sum(v.LAB[auth, v.PAIR[0]]), expected)

    def test_changed_external_table(self):
        table = "\n".join(
            f"| {'ecdsa-p256' if a == 'p256' else a} | {g} | - | - | - | - | {c} | {s} | - | - |"
            for (a, g), (c, s) in v.LAB.items()
        )
        self.assertEqual(v.lab_table(table), v.LAB)
        with self.assertRaisesRegex(ValueError, "External TLS table"):
            v.lab_table(table.replace("13483", "13484"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
