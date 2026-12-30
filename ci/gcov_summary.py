#!/usr/bin/env python3
"""gcov_summary.py — resume la couverture de lignes a partir des .gcov.

Usage : gcov_summary.py <racine_projet> <repertoire_gcov>

Ne garde que les sources du projet (src/ et include/), hors executables de
demonstration (sample, cdsm_view, cdsm_node), et affiche un tableau trie par
couverture croissante puis le total.
"""
import glob
import os
import sys

EXCLUS = ("sample.c", "cdsm_view.c", "cdsm_node.c")


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: gcov_summary.py <racine_projet> <repertoire_gcov>", file=sys.stderr)
        return 2
    root = os.path.realpath(sys.argv[1])
    gcov_dir = sys.argv[2]
    rows = {}
    for fn in glob.glob(os.path.join(gcov_dir, "*.gcov")):
        src = None
        tot = 0
        hit = 0
        with open(fn, errors="replace") as f:
            for line in f:
                parts = line.split(":", 2)
                if len(parts) < 3:
                    continue
                if parts[1].strip() == "0" and parts[2].startswith("Source:"):
                    src = parts[2][7:].strip()
                    continue
                c = parts[0].strip()
                if c in ("-", "=====", "$$$$$"):
                    continue
                tot += 1
                if c != "#####":
                    hit += 1
        if not src:
            continue
        real = os.path.realpath(src)
        if not real.startswith(root + os.sep):
            continue
        rel = os.path.relpath(real, root)
        if not (rel.startswith("src/") or rel.startswith("include/")):
            continue
        if os.path.basename(rel) in EXCLUS:
            continue
        rows[rel] = (tot, hit)
    if not rows:
        print("gcov: aucune donnee (fichiers .gcov absents ?)", file=sys.stderr)
        return 1
    items = sorted(rows.items(), key=lambda kv: (kv[1][1] / kv[1][0]) if kv[1][0] else 1)
    total = sum(v[0] for v in rows.values())
    covered = sum(v[1] for v in rows.values())
    width = max(len(k) for k in rows)
    print(f"{'fichier':{width}s} {'couvert':>8s} {'total':>6s}  {'%':>6s}")
    for name, (t, h) in items:
        pct = 100.0 * h / t if t else 0.0
        print(f"{name:{width}s} {h:8d} {t:6d}  {pct:5.1f}%")
    print("-" * (width + 24))
    print(f"{'TOTAL':{width}s} {covered:8d} {total:6d}  {100.0 * covered / total:5.1f}%")
    return 0


if __name__ == "__main__":
    sys.exit(main())
