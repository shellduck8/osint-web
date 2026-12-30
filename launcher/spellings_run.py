"""Checks other spellings of a username with Maigret, for OSINT Web. One JSON object per line.

A free name on its own proves nothing, so an account is only reported when something on it matches
an account the user marked as theirs: the same photo, the same full name, or a link to it.
"""
import io
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import page_links

PHOTO_KEYS = ("image", "avatar", "avatar_url")
NAME_KEYS = ("fullname", "full_name", "name", "display_name")


def emit(**row):
    print(json.dumps(row), flush=True)


def plain(name):
    """A full name to compare, or None for a single word: too many people are called Luca."""
    words = re.findall(r"\w+", str(name).lower())
    return " ".join(words) if len(words) > 1 and len("".join(words)) > 5 else None


def fingerprint(url):
    """64 bits that stay almost the same when a photo is resized. None for blank or default pictures."""
    from PIL import Image
    if not url or re.search(r"default|placeholder|missing|/letter/|blank", url, re.I) or not page_links.public(url):
        return None
    try:
        request = urllib.request.Request(url, headers={"User-Agent": page_links.AGENT})
        with urllib.request.build_opener(page_links.Careful).open(request, timeout=10) as reply:
            data = reply.read(4_000_000)
        dots = list(Image.open(io.BytesIO(data)).convert("L").resize((9, 8)).tobytes())
    except Exception:  # a photo that can't be read is just not compared
        return None
    if max(dots) - min(dots) < 40:
        return None
    bits = [dots[row * 9 + col] > dots[row * 9 + col + 1] for row in range(8) for col in range(8)]
    return bits if 8 <= sum(bits) <= 56 else None


def same_photo(one, two):
    return bool(one and two) and sum(a != b for a, b in zip(one, two)) <= 4


def main(maigret, job):
    names, clues = job["names"], job["clues"]
    with tempfile.TemporaryDirectory() as folder:
        try:
            subprocess.run([maigret, *names, "--top-sites", "100", "--timeout", "8", "--retries", "0", "--no-recursion",
                            "--no-color", "--no-progressbar", "-J", "ndjson", "--folderoutput", folder],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=200)
        except (OSError, subprocess.TimeoutExpired):
            emit(note="Maigret didn't finish")
        rows = []
        for file in Path(folder).glob("*.json"):
            for line in file.read_text(errors="replace").splitlines():
                try:
                    row = json.loads(line)
                    facts = row["status"].get("ids") or {}
                    rows.append((row["username"], row["url_user"], facts))
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue
    photo = lambda facts: next((str(facts[k]) for k in PHOTO_KEYS if facts.get(k)), "")
    with ThreadPoolExecutor(8) as pool:
        mine = list(pool.map(fingerprint, [clue.get("image") for clue in clues]))
        theirs = list(pool.map(fingerprint, [photo(facts) for _, _, facts in rows]))
    host = lambda url: ".".join(url.split("/")[2].split(".")[-2:]) if url.count("/") > 1 else ""
    for (name, url, facts), bits in zip(rows, theirs):
        why = []
        text = json.dumps(facts, ensure_ascii=False).lower()
        full = {plain(facts[k]) for k in NAME_KEYS if facts.get(k)} - {None}
        for clue, bits_mine in zip(clues, mine):
            # On the same site an identical picture is often just the site's own default.
            if host(url) != host(clue["url"]) and same_photo(bits, bits_mine):
                why.append(f"same photo as your {clue['site']} account")
            if plain(clue.get("name") or "") in full:
                weak = plain(clue["name"]).replace(" ", "") in re.sub(r"[^a-z0-9]", "", name.lower())
                why.append(f"same full name as your {clue['site']} account" + (", but that is also just the username" if weak else ""))
            if re.search(r"(?<![\w.])" + re.escape(clue["user"].lower()) + r"(?![\w.])", text) and clue["user"].lower() != name.lower():
                why.append(f"mentions {clue['user']}")
        if why:
            emit(maybe=name, url=url, why=list(dict.fromkeys(why))[:3])
    emit(note=f"tried {', '.join(names)}: {len(rows)} accounts exist, compared with {len(clues)} of yours")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], json.loads(sys.argv[2])))
