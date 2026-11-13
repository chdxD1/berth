#!/usr/bin/env python3
"""Reads a Prometheus text exposition from stdin.

  metric.py sum NAME [k=v ...]            sum of the matching series (prints "none" if there is none)
  metric.py count NAME [k=v ...]          number of matching series
  metric.py labels LABEL NAME [k=v ...]   sorted values of LABEL of the matching series, space separated
  metric.py lines [k=v ...]               number of series of any metric whose labels match

NAME matches the series name exactly (for histograms use the _count/_sum/_bucket names).
A "k=v" filter matches series that have label k with value v.
"""
import re
import sys

SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})?\s+(\S+)(?:\s+-?\d+)?$')
LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')


def parse(text):
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        m = SAMPLE.match(line)
        if not m:
            continue
        labels = dict(LABEL.findall(m.group(2) or ""))
        try:
            v = float(m.group(3))
        except ValueError:
            continue
        yield m.group(1), labels, v


def fmt(v):
    return str(int(v)) if v == int(v) else repr(v)


def main():
    mode = sys.argv[1]
    args = sys.argv[2:]
    label = None
    name = None
    if mode == "labels":
        label, args = args[0], args[1:]
    if mode != "lines":
        name, args = args[0], args[1:]
    want = dict(a.split("=", 1) for a in args)
    hits = [(n, l, v) for n, l, v in parse(sys.stdin.read())
            if (name is None or n == name) and all(l.get(k) == x for k, x in want.items())]
    if mode == "sum":
        print(fmt(sum(v for _, _, v in hits)) if hits else "none")
    elif mode in ("count", "lines"):
        print(len(hits))
    elif mode == "labels":
        print(" ".join(sorted({l[label] for _, l, _ in hits if label in l}, key=lambda s: (len(s), s))))
    else:
        sys.exit("unknown mode " + mode)


main()
