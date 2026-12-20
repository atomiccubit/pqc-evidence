# Copyright (c) 2026 Atomic Cubit India Private Limited
# SPDX-License-Identifier: MIT
# https://github.com/atomiccubit/pqc-evidence
"""Audit recorded results. Only --fetch and --check-lab make network requests."""
import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent
COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{COMMIT}/gen-val/json-files/"
DATASETS = {
    "ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203-tr1",
    "SHA3-256-2.0", "SHA3-512-2.0", "SHAKE-128-1.0", "SHAKE-256-1.0",
    "SHAKE-128-FIPS202", "SHAKE-256-FIPS202"
}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(name):
    with (ROOT / name).open(encoding="utf8", newline="") as f:
        return list(csv.DictReader(f))


FILES = {
    ".gitattributes",
    ".github/workflows/verify.yml",
    ".gitignore",
    "CHANGELOG.md",
    "CITATION.cff",
    "CONTRIBUTING.md",
    "GLOBAL_COMPARISON.md",
    "LICENSE",
    "LICENSE-DATA",
    "NOTICE.md",
    "README.md",
    "SECURITY.md",
    "cases.csv",
    "sources.csv",
    "test_verify.py",
    "tls.csv",
    "verify.py",
}


def strict_tree():
    """Reject unlisted paths and symbolic links in a release directory."""
    allowed = FILES | {"SHA256SUMS"}
    for path in ROOT.rglob("*"):
        rel = path.relative_to(ROOT)
        if rel.parts[0] == ".git" and (ROOT / ".git").is_dir() and not (ROOT / ".git").is_symlink():
            continue
        name = rel.as_posix()
        check(not path.is_symlink(), f"Unexpected link {name}")
        if path.is_dir():
            check(name in (".github", ".github/workflows"), f"Unexpected directory {name}")
        else:
            check(path.is_file() and name in allowed, f"Unexpected file {name}")


def audit_files():
    entries = (ROOT / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    names = FILES.copy()
    for entry in entries:
        digest, name = entry.split("  ", 1)
        check(name in names, "Unknown or duplicate manifest entry")
        names.remove(name)
        check(sha((ROOT / name).read_bytes()) == digest, f"Changed file {name}")
    check(not names, "Incomplete manifest")


def evidence():
    rows = {}
    counts = Counter()
    ops = Counter()
    hashes = Counter()
    for r in read("cases.csv"):
        ds, status, op = r["dataset"], r["result"], r["operation"]
        key = ds, int(r["tgId"]), int(r["tcId"])
        check(ds in DATASETS and key not in rows, f"Invalid case {key}")
        rows[key] = r
        digest = r["observed_sha256"]
        if status == "pass":
            check(len(digest) == 64 and len(bytes.fromhex(digest)) == 32, str(key))
            if ds.startswith("ML-KEM"):
                ops[op] += 1
            elif op != "LDT":
                hashes[ds.rsplit("-", 1)[0]] += 1
        else:
            check(not digest, f"Unexpected digest {key}")
        counts[status] += 1
    check(counts == {"pass": 1114, "not-run": 3, "outside-input-bits": 3862,
                     "outside-output-bits": 1091}, str(counts))
    check(ops == {"AFT": 25, "encapsulation": 25, "decapsulation-expanded": 27,
                  "encapsulationKeyCheck": 10, "decapsulationKeyCheck-expanded": 10,
                  "decapsulation-seed": 15}, str(ops))
    check(hashes == {"SHA3-256": 152, "SHA3-512": 87, "SHAKE-128": 506,
                     "SHAKE-256": 252}, str(hashes))
    check(Counter(r["result"] for r in rows.values() if r["operation"] == "LDT")
          == {"pass": 5, "not-run": 3}, "Large-data counts differ")
    print("ML-KEM-768 97 core + 15 seed checks | SHA3/SHAKE 997 | large data 5/8")
    print("Excluded partial bytes by input/output:", 3862, 1091)
    return rows


def sources():
    files = {}
    for r in read("sources.csv"):
        ds, name = r["dataset"], r["file"]
        check(ds in DATASETS and name in ("prompt.json", "expectedResults.json"),
              "Unknown upstream input")
        url = BASE + ds + "/" + name
        check(url == r["source"] and (ds, name) not in files, "Source manifest mismatch")
        check(len(r["sha256"]) == 64 and len(bytes.fromhex(r["sha256"])) == 32,
              "Invalid source hash")
        files[ds, name] = (url, r["sha256"])
    check(len(files) == 16, "Missing source files")

    return files


def compare(rows, directory):
    files = sources()

    def load(ds, name):
        url, digest = files[ds, name]
        if directory is None:
            with urlopen(url, timeout=60) as response:
                data = response.read()
        else:
            data = (directory / ds / name).read_bytes()
        check(sha(data) == digest, f"Upstream hash mismatch {ds}/{name}")
        return json.loads(data)

    matches = 0
    remaining = dict(rows)
    for ds in sorted(DATASETS):
        prompt = load(ds, "prompt.json")
        expected = load(ds, "expectedResults.json")
        check(prompt["vsId"] == expected["vsId"], "Different vector sets")
        wanted = {(g["tgId"], t["tcId"]): t for g in expected["testGroups"] for t in g["tests"]}
        for group in prompt["testGroups"]:
            if group.get("parameterSet", "ML-KEM-768") != "ML-KEM-768":
                continue
            op = group.get("function", group["testType"])
            if group.get("keyFormat"):
                op += "-" + group["keyFormat"]
            for t in group["tests"]:
                key = ds, group["tgId"], t["tcId"]
                r = remaining.pop(key)
                check(op == r["operation"], f"Wrong operation {key}")
                if t.get("len", 0) % 8:
                    status = "outside-input-bits"
                elif t.get("outLen", 0) % 8:
                    status = "outside-output-bits"
                elif op == "LDT" and t["largeMsg"]["fullLength"] // 8 > (
                        (4 if ds.startswith("SHA3-256") else 2) * 1024**3):
                    status = "not-run"
                else:
                    status = "pass"
                check(status == r["result"], f"Wrong disposition {key}")
                if status == "pass":
                    encoded = json.dumps(wanted[key[1:]], sort_keys=True, separators=(",", ":"))
                    check(sha(encoded.encode()) == r["observed_sha256"], f"Different result {key}")
                    matches += 1
    check(not remaining and matches == 1114, "Incomplete coverage")
    print("Verified 16 pinned inputs and 1,114 recorded result digests against expected values.")


LAB_REVISION = "563a305c1637e63b14e5d8799c6cf41562ae9d5e"
LAB_URL = f"https://raw.githubusercontent.com/Danix29/pq-tls-lab/{LAB_REVISION}/README.md"
LAB_SHA256 = "e9fb0c61e0365859e2a82a67f3c7bf0498613e3e54ca41a5aa962421c05512ab"
# Published directional counts (client, server). Attribution in GLOBAL_COMPARISON.md.
PAIR = ("X25519", "X25519MLKEM768")
LAB = {
    ("p256", PAIR[0]): (304, 754),
    ("p256", PAIR[1]): (1480, 1843),
    ("mldsa87", PAIR[0]): (304, 12395),
    ("mldsa87", PAIR[1]): (1480, 13483),
}


def lab_table(text):
    names = {"ecdsa-p256": "p256", "mldsa87": "mldsa87"}
    result = {}
    for line in text.splitlines():
        fields = [x.strip() for x in line.strip().strip("|").split("|")]
        if len(fields) != 10 or fields[0] not in names or fields[1] not in PAIR:
            continue
        key = names[fields[0]], fields[1]
        check(key not in result, "Duplicate external TLS profile")
        result[key] = int(fields[6]), int(fields[7])
    check(result == LAB, "External TLS table differs from the four reference rows")
    return result


def check_lab():
    with urlopen(LAB_URL, timeout=60) as response:
        data = response.read()
    check(sha(data) == LAB_SHA256, "External report checksum mismatch")
    lab_table(data.decode("utf8"))
    print("Verified four published TLS rows against the pinned pq-tls-lab report.")


def paired_changes(trials):
    pairs = defaultdict(dict)
    for r in trials:
        if r["group"] not in PAIR:
            continue
        key = r["authentication"], r["date"], int(r["block"])
        group = r["group"]
        check(group not in pairs[key], "Duplicate paired observation")
        pairs[key][group] = tuple(int(r[k]) for k in ("client_bytes", "server_bytes", "total_bytes"))
    result = defaultdict(list)
    for (auth, date, block), observations in sorted(pairs.items()):
        check(set(observations) == set(PAIR), "Incomplete pair")
        base, hybrid = (observations[group] for group in PAIR)
        result[auth, date].append(tuple(y - x for x, y in zip(base, hybrid)))
    return result


def show_comparison(trials):
    changes = paired_changes(trials)
    print("X25519 to X25519MLKEM768 | paired changes in TLS bytes")
    for auth in ("p256", "mldsa87"):
        totals = []
        for date in ("2026-12-03", "2026-12-04", "2026-12-18"):
            group = changes[auth, date]
            check(len(group) == 40, "Expected 40 pairs per date and authentication")
            delta = [x[2] for x in group]
            totals.extend(delta)
            print(auth, date, "median", median(delta), "range", min(delta), "to", max(delta))
        print(auth, "pairs at +2264:", totals.count(2264), "of", len(totals))
        local = []
        for group in PAIR:
            sizes = [int(r["total_bytes"]) for r in trials if r["date"] == "2026-12-18"
                     and r["authentication"] == auth and r["group"] == group]
            local.append(median(sizes))
        lab = [sum(LAB[auth, g]) for g in PAIR]
        print(auth, "Dec 18 difference of medians", local[1] - local[0],
              "| published pq-tls-lab difference", lab[1] - lab[0])


def tls():
    profiles = {(g, a) for g in ("X25519", "X25519MLKEM768", "secp384r1", "SecP384r1MLKEM1024")
                for a in ("mldsa87", "p256")}
    builds = {"2026-12-03": "3.5.9", "2026-12-04": "3.5.9", "2026-12-18": "3.5.10"}
    blocks = defaultdict(dict)
    values = defaultdict(list)
    trials = read("tls.csv")
    for r in trials:
        date, b, pos = r["date"], int(r["block"]), int(r["position"])
        p = r["group"], r["authentication"]
        block = blocks[date, b]
        check(builds[date] == r["openssl"] and 1 <= b <= 40 and 1 <= pos <= 8
              and pos not in block and p in profiles, "Invalid TLS trial")
        block[pos] = p
        c, s, total = (int(r[x]) for x in ("client_bytes", "server_bytes", "total_bytes"))
        check(c > 0 and s > 0 and c + s == total, "TLS total mismatch")
        values[(date,) + p].append(total)
    check(len(blocks) == 120 and all(set(b.values()) == profiles for b in blocks.values()),
          "TLS block missing or duplicated")
    print("960 TLS trials | median total handshake bytes for each 40-trial group")
    for key, sizes in sorted(values.items()):
        print(*key, median(sizes))
    show_comparison(trials)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--fetch", action="store_true", help="Read 16 pinned NIST files online")
    options.add_argument("--vectors", type=Path, help="Local ACVP-Server gen-val/json-files folder")
    parser.add_argument("--strict", action="store_true",
                        help="Reject unexpected release files, folders and links")
    parser.add_argument("--check-lab", action="store_true",
                        help="Download and check the pinned external TLS report")
    args = parser.parse_args()
    if args.strict:
        strict_tree()
    audit_files()
    print("Atomic Cubit India Private Limited | PQC Evidence | 2026-12-19 snapshot")
    print("https://github.com/atomiccubit/pqc-evidence")
    sources()
    rows = evidence()
    tls()
    if args.check_lab:
        check_lab()
    if args.fetch or args.vectors:
        compare(rows, args.vectors)
    else:
        print("NIST inputs not compared. Use --fetch or --vectors to compare public vectors.")
