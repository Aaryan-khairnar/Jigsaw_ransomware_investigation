#!/usr/bin/env python3
"""Diff two Export-Csv listings (your old baseline format and the new format both work).
Hash listings compare the SHA-256; metadata listings compare Length + LastWriteTime.
usage: python3 fsdiff.py before.csv after.csv OUTPREFIX"""
import csv, re, sys

IGNORE = ("\\jigsaw-lab\\evidence", "\\windows\\evidence-after", "\\windows\\fakenet")   # our own folders

def load(path):
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        rows = list(csv.DictReader(f))
    name = "FullName" if "FullName" in rows[0] else "Path"
    out = {}
    for r in rows:
        full = r[name]
        if any(x in full.lower() for x in IGNORE):
            continue
        r["_name"] = full
        out[full.lower()] = r
    return out

before, after = load(sys.argv[1]), load(sys.argv[2])
sample = next(iter(after.values()))
hashed = "Hash" in sample or "SHA256" in sample
sig = (lambda r: r.get("Hash") or r.get("SHA256")) if hashed else (lambda r: (r["Length"], r["LastWriteTime"]))

new = sorted(k for k in after if k not in before)
gone = sorted(k for k in before if k not in after)
chg = sorted(k for k in after if k in before and sig(after[k]) != sig(before[k]))
print(f"mode={'sha256' if hashed else 'size+mtime'} before={len(before)} after={len(after)} "
      f"new={len(new)} deleted={len(gone)} changed={len(chg)}")

for label, keys, src in (("new", new, after), ("deleted", gone, before), ("changed", chg, after)):
    with open(f"{sys.argv[3]}-{label}.txt", "w") as f:
        f.write("\n".join(src[k]["_name"] for k in keys))

hot = re.compile(r"\.fun\b|\\frfx\\|\\drpbx\\|\\system32work\\|\\jigsaw-lab\\testfiles\\|control", re.I)
for label, keys, src in (("NEW", new, after), ("DELETED", gone, before), ("CHANGED", chg, after)):
    print(f"\n== {label} (matching .fun / Frfx / Drpbx / System32Work / TestFiles / control) ==")
    for k in keys:
        if hot.search(k):
            print(src[k]["_name"])
