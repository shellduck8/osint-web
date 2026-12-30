"""mosint email lookup for OSINT Web, one JSON object per line.

Only the sources that say something about the owner are asked: Gravatar, PGP keys, and two lists of
leaks. mosint never shows leaked passwords. LeakCheck is left out because it runs on its own.
"""
import json
import subprocess
import sys

SOURCES = "gravatar,pgp,infostealer,breach"


def emit(**row):
    print(json.dumps(row), flush=True)


def main(program, email):
    try:
        run = subprocess.run([program, "scan", "--json", "--no-cache", "--only", SOURCES, email],
                             capture_output=True, text=True, timeout=90, stdin=subprocess.DEVNULL)
        data = json.loads(run.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        emit(note="mosint gave no usable answer")
        return 3
    things = {thing["id"]: thing for thing in data.get("entities") or []}
    links = data.get("edges") or []
    for link in links:
        if link["from"] != data.get("seed") or link.get("status") != "observed":
            continue  # "possible" ones are guesses
        thing = things.get(link["to"], {})
        if thing.get("type") == "public_profile" and thing["value"].startswith("http"):
            details = {}
            for more in links:
                other = things.get(more["to"], {})
                if more["from"] == link["to"] and other.get("type") in ("name", "username", "location", "url", "website"):
                    details.setdefault({"name": "fullname", "username": "profile_username", "url": "website"}
                                       .get(other["type"], other["type"]), other["value"][:590])
            emit(site=thing["value"], details=details)
        elif thing.get("type") in ("breach", "infostealer", "stealer_log"):
            emit(breach=str(thing["value"])[:80], note=f"{email} is listed in this leak.")
    errors = data.get("errors") or []
    if errors:
        emit(note=f"{len(errors)} of {SOURCES.count(',') + 1} sources didn't answer")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
