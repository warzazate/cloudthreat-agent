"""Obfuscated copy of a Terraform lab, against contamination (phase 5): every resource and data
block label is renamed to a neutral one (n01, n02...) and every reference follows, so the rules
cannot lean on telling names (run-command-on-vm, globalAdmin). Types stay: they are the meaning.
Deterministic (order of appearance), so a benchmark run is reproducible. The lab code is
transformed at run time, never committed (it belongs to its authors).

Usage: python scripts/obfuscate_lab.py SRC_DIR DST_DIR   (prints the address map as JSON)
"""

import json
import re
import shutil
import sys
from pathlib import Path

BLOCK = re.compile(r'^(\s*(resource|data)\s+"([^"]+)"\s+")([^"]+)(")', re.M)


def obfuscate(src: Path, dst: Path) -> dict[str, str]:
    """Copy src (*.tf of one directory) to dst with neutral labels; returns the address map
    (original Terraform address -> new one)."""
    files = sorted(src.glob("*.tf"))
    texts = {f.name: f.read_text(encoding="utf-8") for f in files}
    mapping: dict[str, str] = {}
    for text in texts.values():
        for m in BLOCK.finditer(text):
            kind, rtype, name = m[2], m[3], m[4]
            old = f"{'data.' if kind == 'data' else ''}{rtype}.{name}"
            mapping.setdefault(
                old, f"{'data.' if kind == 'data' else ''}{rtype}.n{len(mapping) + 1:02d}"
            )
    dst.mkdir(parents=True, exist_ok=True)
    for f in src.iterdir():  # files the labs read (secret.txt, scripts) keep their name
        if f.is_file() and f.suffix != ".tf":
            shutil.copyfile(f, dst / f.name)
    for fname, text in texts.items():
        text = BLOCK.sub(lambda m: m[1] + _label(mapping, m[2], m[3], m[4]) + m[5], text)
        for old, new in mapping.items():
            # a resource reference is not preceded by "data." (that one is the data block)
            guard = "" if old.startswith("data.") else r"(?<!data\.)"
            text = re.sub(rf"(?<![\w-]){guard}{re.escape(old)}(?![\w-])", new, text)
        (dst / fname).write_text(text, encoding="utf-8")
    return mapping


def _label(mapping: dict[str, str], kind: str, rtype: str, name: str) -> str:
    return mapping[f"{'data.' if kind == 'data' else ''}{rtype}.{name}"].rsplit(".", 1)[1]


def rename(address: str, mapping: dict[str, str]) -> str:
    """Address in the obfuscated lab, also for sub-nodes such as <vm>.identity."""
    for old, new in mapping.items():
        if address == old or address.startswith(old + "."):
            return new + address[len(old) :]
    return address  # not a block: Global Administrator, Azure root scope...


if __name__ == "__main__":
    print(json.dumps(obfuscate(Path(sys.argv[1]), Path(sys.argv[2])), indent=2))
