"""Regenerate src/cloudthreat/data/azure_builtin_roles.json from the Microsoft Azure docs.

Source: github.com/MicrosoftDocs/azure-docs, articles/role-based-access-control/built-in-roles/
(generated reference pages: each built-in role with its JSON definition). Licence CC BY 4.0,
attribution in NOTICE. Phase 4: cross-check against the Azure REST API roleDefinitions.

Usage: python scripts/update_builtin_roles.py [git ref]   (default: main)
"""

import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

REPO = "MicrosoftDocs/azure-docs"
DOCS_DIR = "articles/role-based-access-control/built-in-roles"
OUT = Path(__file__).parents[1] / "src" / "cloudthreat" / "data" / "azure_builtin_roles.json"
JSON_BLOCK = re.compile(r"```json\s*\n(.*?)\n```", re.S)


def get(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 fixed https GitHub URLs
        return str(r.read().decode("utf-8"))


def get_json(url: str) -> Any:
    return json.loads(get(url))


def main(argv: list[str]) -> int:
    ref = argv[0] if argv else "main"
    commit = get_json(f"https://api.github.com/repos/{REPO}/commits/{ref}")
    sha, date = commit["sha"], commit["commit"]["committer"]["date"]
    listing = get_json(f"https://api.github.com/repos/{REPO}/contents/{DOCS_DIR}?ref={sha}")
    roles: dict[str, dict[str, Any]] = {}
    for f in sorted(x["name"] for x in listing if x["name"].endswith(".md")):
        page = get(f"https://raw.githubusercontent.com/{REPO}/{sha}/{DOCS_DIR}/{f}")
        for block in JSON_BLOCK.findall(page):
            d = json.loads(block)
            if d.get("roleType") != "BuiltInRole":
                continue
            perms = d.get("permissions", [])
            roles[d["roleName"]] = {
                "id": d["name"],
                "page": f,
                **{
                    out: sorted({a for p in perms for a in p.get(key, [])})
                    for out, key in [
                        ("actions", "actions"),
                        ("not_actions", "notActions"),
                        ("data_actions", "dataActions"),
                        ("not_data_actions", "notDataActions"),
                    ]
                },
            }
    if len(roles) < 100:  # the page format changed: refuse to write a truncated catalogue
        print(f"only {len(roles)} roles parsed, file not written", file=sys.stderr)
        return 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "source": f"https://github.com/{REPO}/tree/{sha}/{DOCS_DIR}",
        "commit": sha,
        "commit_date": date,
        "license": "CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), Microsoft",
        "roles": dict(sorted(roles.items())),
    }
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(roles)} built-in roles written to {OUT} (commit {sha[:12]}, {date})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
