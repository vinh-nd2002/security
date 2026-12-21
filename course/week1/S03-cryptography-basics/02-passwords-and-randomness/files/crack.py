#!/usr/bin/env python3
"""Dictionary attack on a leaked password table (training lab, Session 3 module 02).

Tries every word in a wordlist against three kinds of stored passwords:
  md5     unsalted MD5         (one hash per word covers every user)
  sha256  unsalted SHA-256     (same)
  bcrypt  bcrypt, cost 10      (every hash has its own salt: one check per word PER USER)

Usage:
  python crack.py                      # default files, 60 second budget for bcrypt
  python crack.py --budget 0           # no time limit for bcrypt (takes a long time)
  python crack.py --export             # also write md5.txt, sha256.txt, bcrypt.txt for hashcat

Needs Python 3.8+ and the bcrypt package:  pip install bcrypt
"""
import argparse
import csv
import hashlib
import sys
import time

try:
    import bcrypt
except ImportError:
    sys.exit("The bcrypt package is missing. Install it with:  pip install bcrypt")


def load(hash_file, word_file):
    with open(hash_file, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    with open(word_file, encoding="utf-8") as f:
        words = [w.rstrip("\r\n") for w in f if w.strip()]
    return rows, words


def crack_fast(rows, words, algo):
    """Unsalted hash: hash each word once, then look it up among ALL users at the same time."""
    targets = {}
    for r in rows:
        targets.setdefault(r["hash"].lower(), []).append(r["username"])
    found = []
    start = time.perf_counter()
    for w in words:
        digest = hashlib.new(algo, w.encode("utf-8")).hexdigest()
        if digest in targets:
            for user in targets[digest]:
                found.append((user, w))
    elapsed = time.perf_counter() - start
    return found, len(words), elapsed, len(words)


def crack_bcrypt(rows, words, budget):
    """Salted, slow hash: every word must be checked against every remaining hash separately."""
    remaining = [(r["username"], r["hash"].encode("ascii")) for r in rows]
    found, guesses, words_done = [], 0, 0
    start = time.perf_counter()
    out_of_time = False
    for w in words:
        pw = w.encode("utf-8")
        for user, h in list(remaining):
            guesses += 1
            if bcrypt.checkpw(pw, h):
                found.append((user, w))
                remaining.remove((user, h))
                print(f"  CRACKED  {user:<14} {w}")
            if budget and time.perf_counter() - start > budget:
                out_of_time = True
                break
        if out_of_time:
            break
        words_done += 1
        if not remaining:
            break
    elapsed = time.perf_counter() - start
    return found, guesses, elapsed, words_done, len(remaining), out_of_time


def human(seconds):
    if seconds < 1:
        return f"{seconds:.4f} s"
    if seconds < 120:
        return f"{seconds:.1f} s"
    if seconds < 7200:
        return f"{seconds / 60:.0f} min"
    if seconds < 172800:
        return f"{seconds / 3600:.1f} hours"
    return f"{seconds / 86400:.1f} days"


def main():
    ap = argparse.ArgumentParser(description="Dictionary attack on leaked_hashes.csv")
    ap.add_argument("--hashes", default="leaked_hashes.csv")
    ap.add_argument("--wordlist", default="wordlist.txt")
    ap.add_argument("--budget", type=float, default=60, help="seconds allowed for bcrypt (0 = no limit)")
    ap.add_argument("--export", action="store_true", help="write md5.txt, sha256.txt, bcrypt.txt for hashcat")
    args = ap.parse_args()

    rows, words = load(args.hashes, args.wordlist)
    print(f"Python {sys.version.split()[0]}, bcrypt {getattr(bcrypt, '__version__', '?')}")
    print(f"Loaded {len(rows)} hashes from {args.hashes} and {len(words):,} words from {args.wordlist}\n")

    by_algo = {}
    for r in rows:
        by_algo.setdefault(r["algorithm"], []).append(r)

    if args.export:
        for algo, group in by_algo.items():
            with open(f"{algo}.txt", "w", newline="\n") as f:
                f.write("\n".join(r["hash"] for r in group) + "\n")
        print("Wrote md5.txt, sha256.txt and bcrypt.txt. Example hashcat commands:")
        print("  hashcat -m 0    -a 0 md5.txt    wordlist.txt")
        print("  hashcat -m 1400 -a 0 sha256.txt wordlist.txt")
        print("  hashcat -m 3200 -a 0 bcrypt.txt wordlist.txt\n")

    summary = []
    for algo in ("md5", "sha256"):
        group = by_algo.get(algo, [])
        if not group:
            continue
        print(f"== {algo} ({group[0]['system']}): {len(group)} hashes, unsalted ==")
        found, guesses, elapsed, _ = crack_fast(group, words, algo)
        for user, w in found:
            print(f"  CRACKED  {user:<14} {w}")
        rate = guesses / elapsed if elapsed else float("inf")
        print(f"  Result: {len(found)}/{len(group)} cracked | {guesses:,} hashes computed in {human(elapsed)}"
              f" | about {rate:,.0f} guesses/s\n")
        summary.append((algo, len(found), len(group), elapsed, rate, ""))

    group = by_algo.get("bcrypt", [])
    if group:
        cost = group[0]["hash"].split("$")[2]
        limit = f"{args.budget:g} s" if args.budget else "none"
        print(f"== bcrypt ({group[0]['system']}): {len(group)} hashes, cost {cost}, a different salt in every hash ==")
        print(f"  Time budget: {limit}  (change it with --budget SECONDS, 0 = no limit)")
        found, guesses, elapsed, words_done, left, out_of_time = crack_bcrypt(group, words, args.budget)
        rate = guesses / elapsed if elapsed else 0
        note = ""
        if out_of_time:
            todo = (len(words) - words_done) * left
            note = f"estimated {human(todo / rate)} more to try every word against the {left} hashes left"
            print(f"  Budget reached after {words_done:,} of {len(words):,} words.")
        print(f"  Result: {len(found)}/{len(group)} cracked | {guesses:,} checks in {human(elapsed)}"
              f" | about {rate:,.1f} guesses/s")
        if note:
            print(f"  At this speed: {note}")
        print()
        summary.append(("bcrypt", len(found), len(group), elapsed, rate, note))

    print("Summary")
    print(f"  {'algorithm':<10}{'cracked':>9}{'time':>12}{'guesses/s':>16}")
    for algo, n, total, elapsed, rate, _ in summary:
        print(f"  {algo:<10}{f'{n}/{total}':>9}{human(elapsed):>12}{rate:>16,.0f}")


if __name__ == "__main__":
    main()
