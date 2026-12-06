"""Keep ambiguous Zero Wire briefings available for bounded editorial review."""
import argparse
import hashlib
import json
import re
from pathlib import Path
from tempfile import NamedTemporaryFile

from sync.common import CACHE_DIR

FEED = "Cloudflare Zero Wire"
URL = "https://radar.cloudflare.com/security/zero-wire/rss"
DIRECTORY = CACHE_DIR / "zero-wire"


def store(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile("w", dir=path.parent, delete=False) as tmp:
        json.dump(value, tmp, ensure_ascii=False)
    Path(tmp.name).replace(path)


def subjects(item, title_ids, directory=None):
    ids = item["cve_ids"]
    if len(ids) == 1 and (title_ids == ids or ids[0] in item["url"].upper()):
        return ids
    record = {k: item[k] for k in ("url", "title", "published_at", "summary", "cve_ids")}
    key = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
    folder = directory or DIRECTORY
    decision = folder / "decisions" / (key + ".json")
    if decision.exists():
        return json.loads(decision.read_text())["subjects"]
    path = folder / "articles" / (key + ".json")
    if not path.exists():
        store(path, record)
    return []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key")
    parser.add_argument("--subjects", nargs="*")
    args = parser.parse_args()
    if not args.key:
        if args.subjects is not None:
            parser.error("--subjects requires --key")
        for path in sorted((DIRECTORY / "articles").glob("*.json")):
            if not (DIRECTORY / "decisions" / path.name).exists():
                record = json.loads(path.read_text())
                print(path.stem, record["title"], record["cve_ids"])
        return
    if not re.fullmatch("[0-9a-f]{64}", args.key):
        parser.error("invalid review key")
    name = args.key + ".json"
    record = json.loads((DIRECTORY / "articles" / name).read_text())
    if args.subjects is None:
        print(json.dumps(record, ensure_ascii=False))
    elif set(args.subjects) <= set(record["cve_ids"]):
        store(DIRECTORY / "decisions" / name, {"subjects": list(dict.fromkeys(args.subjects))})
    else:
        parser.error("subjects must come from the briefing")


if __name__ == "__main__":
    main()
