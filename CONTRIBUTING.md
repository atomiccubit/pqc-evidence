# Contributing

To report a discrepancy, include the Python version, command, relevant dataset and IDs or TLS date and block, expected result and observed result. Use public, synthetic examples. Omit machine paths, personal data, keys and confidential logs. For sensitive reports see SECURITY.md.

Run `python3 -I -B test_verify.py` locally. Include a focused regression test for verifier changes. Keep the dated evidence immutable. Propose corrections with a source and explanation so maintainers can version them separately. Contribute only material you are entitled to license under the terms in NOTICE.md.

After reviewing intentional changes, a maintainer can regenerate the manifest from the fixed file list in verify.py using the following command from the root.

```sh
python3 -B -c "import verify as v; v.strict_tree(); (v.ROOT/'SHA256SUMS').write_bytes(''.join(v.sha((v.ROOT/n).read_bytes())+'  '+n+chr(10) for n in sorted(v.FILES)).encode('ascii'))"
```

Inspect the diff before accepting the new hashes. Regenerating hashes cannot settle a disagreement with the upstream data. Repeat the strict and online checks before release.

Run `python3 -I -B verify.py --strict --fetch --check-lab` to check both public sources. Keep changed source revisions and fresh measurements separate from this dated snapshot.
