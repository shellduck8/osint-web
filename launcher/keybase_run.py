"""Keybase lookup for OSINT Web, one JSON object per line. Free, no login.

People prove on Keybase that other accounts and websites are theirs, so these links are certain.
"""
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


def emit(**row):
    print(json.dumps(row), flush=True)


def main(user):
    if not re.fullmatch(r"[A-Za-z0-9_]{2,16}", user):  # can't exist there
        return 0
    query = urllib.parse.urlencode({"usernames": user, "fields": "basics,profile,proofs_summary"})
    request = urllib.request.Request("https://keybase.io/_/api/1.0/user/lookup.json?" + query,
                                     headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as reply:
            found = json.load(reply).get("them") or []
    except urllib.error.HTTPError as error:
        emit(note=f"Keybase answered with error {error.code}")
        return 3
    except (OSError, ValueError):
        emit(note="Keybase didn't answer")
        return 3
    if not found or not found[0]:
        return 0
    person = found[0]
    profile = person.get("profile") or {}
    proofs = [p.get("service_url") for p in (person.get("proofs_summary") or {}).get("all") or [] if p.get("state") == 1]
    proofs = ["https://x.com/" + p.split("/")[-1] if p.startswith("https://twitter.com/") else p for p in proofs if p]
    details = {"fullname": profile.get("full_name"), "location": profile.get("location"), "bio": profile.get("bio"),
               "links": " ".join(dict.fromkeys(proofs))}
    emit(site=f"https://keybase.io/{user}", details={k: str(v)[:590] for k, v in details.items() if v})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
