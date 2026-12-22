#!/usr/bin/env python3
"""Check that every `path:Lx-Ly` citation in docs/grounding/*.md names an
existing file and an in-range line span in this checkout.

Run from anywhere: python3 docs/grounding/check_citations.py
Exit status is non-zero when any citation fails. This checks existence and
bounds only; whether the cited lines still say what the grounding claims has
to be re-read after a re-pin.
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CITE = re.compile(r'`([A-Za-z0-9_./@+{}-]+):L(\d+)(?:-L?(\d+))?`')


def main() -> int:
    lengths = {}
    failed = 0
    for doc in sorted(HERE.glob('*.md')):
        count = 0
        for match in CITE.finditer(doc.read_text()):
            count += 1
            path, start = match.group(1), int(match.group(2))
            end = int(match.group(3) or start)
            target = ROOT / path
            if not target.is_file():
                failed += 1
                print(f'{doc.name}: missing file {path}')
                continue
            if path not in lengths:
                lengths[path] = len(target.read_text(errors='replace').splitlines())
            if start < 1 or end < start or end > lengths[path]:
                failed += 1
                print(f'{doc.name}: out of range {path}:L{start}-L{end} '
                      f'(file has {lengths[path]} lines)')
        print(f'{doc.name}: {count} citations')
    print(f'{failed} failing citation(s)')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
