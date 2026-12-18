#!/usr/bin/env python3
"""Copy the reviews approved in the Ravnir Portal into the website (site/reviews.json).

  python3 scripts/pull_reviews.py https://portal.example.com          # then rebuild and deploy the site

Only reviews an admin approved in the portal are served by its /reviews.json, each written by a signed-in customer who confirmed they
wrote it and agreed to its publication. Entries in site/reviews.json that are not approved (drafts) are kept as they are."""
from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

FILE = Path(__file__).resolve().parents[1] / "site" / "reviews.json"


def clean(r: dict) -> dict:
    out = {"name": str(r["name"]).strip()[:80], "role": str(r.get("role", "")).strip()[:80], "org": str(r.get("org", "")).strip()[:120],
           "stars": int(r["stars"]), "approved": True, "text": str(r["text"]).strip()[:600]}
    if not out["name"] or not out["text"] or not 1 <= out["stars"] <= 5 or r.get("approved") is not True:
        raise ValueError(f"bad review entry: {r!r}")
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 1 or not argv[0].startswith("https://"):
        print(__doc__, file=sys.stderr)
        return 2
    with urllib.request.urlopen(argv[0].rstrip("/") + "/reviews.json", timeout=20) as resp:
        approved = [clean(r) for r in json.loads(resp.read(1_000_000))["reviews"]]
    data = json.loads(FILE.read_text(encoding="utf-8"))
    names = {r["name"].casefold() for r in approved}
    kept = [r for r in data.get("reviews", []) if r.get("approved") is not True and r.get("name", "").casefold() not in names]
    data["reviews"] = approved + kept
    FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"published": len(approved), "drafts_kept": len(kept)}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
