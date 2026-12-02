#!/usr/bin/env python3
"""
match_cracked.py - Match NetExec NTLM dumps against Hashtopolis cracked output.

Inputs
  -n / --nxc     NetExec output (console paste, --sam/--ntds output, or the
                 ~/.nxc/logs/*.ntds / *.sam files). Any line containing
                 user:RID:LMHASH:NTHASH::: is parsed; prefixes like
                 "SMB 10.0.0.1 445 DC01" are ignored.
  -c / --cracked Hashtopolis "export cracked" file: one hash:plain per line.
                 $HEX[...] plaintexts are decoded.

Output
  username:password (default), or CSV / TSV with -f.

Examples
  python3 match_cracked.py -n dc01.ntds -c cracked.txt
  python3 match_cracked.py -n nxc_out.txt -c cracked.txt -f csv -o creds.csv --no-machine --no-history
"""
import argparse
import csv
import re
import sys
from collections import Counter

# user:RID:LM:NT:::  (user may include DOMAIN\ and can contain spaces)
NTDS_RE = re.compile(
    r"(?P<user>[^\s:][^:]*?):(?P<rid>\d+):(?P<lm>[0-9a-fA-F]{32}):(?P<nt>[0-9a-fA-F]{32}):::"
)
NXC_PREFIX_RE = re.compile(r"^\s*[A-Z]{2,6}\s+\S+\s+\d{1,5}\s+\S+\s+")
EMPTY_NT ="31d6cfe0d16ae931b73c59d7e0c089c0"


def decode_plain(p: str) -> str:
    m = re.fullmatch(r"\$HEX\[([0-9a-fA-F]*)\]", p)
    if not m:
        return p
    raw = bytes.fromhex(m.group(1))
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return p


def load_cracked(path: str) -> dict:
    cracked = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line or ":" not in line:
                continue
            # split on the FIRST colon only: passwords can contain ':'
            h, plain = line.split(":", 1)
            h = h.strip().lower()
            if re.fullmatch(r"[0-9a-f]{32}", h):
                cracked[h] = decode_plain(plain)
    return cracked


def load_nxc(path: str) -> list:
    entries, seen = [], set()
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            # strip ANSI colour codes from pasted console output
            line = re.sub(r"\x1b\[[0-9;]*m", "", line)
            # strip NetExec prefix: PROTO  IP  PORT  HOST
            line = NXC_PREFIX_RE.sub("", line).strip()
            for m in NTDS_RE.finditer(line):
                user = m.group("user").strip()
                nt = m.group("nt").lower()
                key = (user.lower(), nt)
                if key in seen:
                    continue
                seen.add(key)
                entries.append({"user": user, "rid": m.group("rid"), "nt": nt})
    return entries


def main():
    ap = argparse.ArgumentParser(description="Match NetExec hashes to Hashtopolis cracked output.")
    ap.add_argument("-n", "--nxc", required=True, help="NetExec hash output file")
    ap.add_argument("-c", "--cracked", required=True, help="Hashtopolis cracked export (hash:plain)")
    ap.add_argument("-o", "--output", help="Write results to a file (default: stdout)")
    ap.add_argument("-f", "--format", choices=["colon", "csv", "tsv"], default="colon")
    ap.add_argument("--no-machine", action="store_true", help="Skip machine accounts (ending in $)")
    ap.add_argument("--no-history", action="store_true", help="Skip password history entries (_historyN)")
    ap.add_argument("--hash", action="store_true", help="Include the NT hash in the output")
    ap.add_argument("--uncracked", help="Also write uncracked user:hash lines to this file")
    args = ap.parse_args()

    cracked = load_cracked(args.cracked)
    entries = load_nxc(args.nxc)

    if args.no_machine:
        entries = [e for e in entries if not e["user"].endswith("$")]
    if args.no_history:
        entries = [e for e in entries if not re.search(r"_history\d+$", e["user"], re.I)]

    results, uncracked = [], []
    for e in entries:
        if e["nt"] == EMPTY_NT:
            results.append({**e, "password": "", "note": "empty password"})
        elif e["nt"] in cracked:
            results.append({**e, "password": cracked[e["nt"]], "note": ""})
        else:
            uncracked.append(e)

    out = open(args.output, "w", newline="", encoding="utf-8") if args.output else sys.stdout
    fields = ["user", "password"] + (["nt"] if args.hash else []) + ["note"]
    if args.format == "colon":
        for r in results:
            parts = [r["user"], r["password"]] + ([r["nt"]] if args.hash else [])
            note = f"  # {r['note']}" if r["note"] else ""
            out.write(":".join(parts) + note + "\n")
    else:
        w = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore",
                           delimiter="," if args.format == "csv" else "\t")
        w.writeheader()
        w.writerows(results)
    if args.output:
        out.close()

    if args.uncracked:
        with open(args.uncracked, "w", encoding="utf-8") as f:
            for e in uncracked:
                f.write(f"{e['user']}:{e['nt']}\n")

    # summary to stderr so it doesn't pollute piped output
    total = len(entries)
    pct = (len(results) / total * 100) if total else 0
    print(f"\n[+] {len(results)}/{total} accounts cracked ({pct:.1f}%)", file=sys.stderr)
    reuse = Counter(r["password"] for r in results if r["password"])
    shared = [(p, c) for p, c in reuse.most_common() if c > 1]
    if shared:
        print("[+] Reused passwords:", file=sys.stderr)
        for p, c in shared[:10]:
            print(f"    {c:>4}  {p}", file=sys.stderr)


if __name__ == "__main__":
    main()
