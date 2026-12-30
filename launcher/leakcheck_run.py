"""LeakCheck's free public lookup for OSINT Web, one JSON object per line.

It names the breaches an email or username is in and the kinds of data that leaked. It never
returns the leaked data itself.
"""
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

MOST = 40  # newest breaches to draw


def emit(**row):
    print(json.dumps(row), flush=True)


def main(target):
    url = "https://leakcheck.io/api/public?" + urllib.parse.urlencode({"check": target})
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=25) as reply:
            data = json.load(reply)
    except urllib.error.HTTPError as error:
        emit(note="Too many lookups. Try again later." if error.code == 429 else f"LeakCheck answered with error {error.code}")
        return 3
    except (OSError, ValueError):
        emit(note="LeakCheck didn't answer")
        return 3
    if not data.get("success"):
        if data.get("error") == "Not found":
            return 0
        emit(note=str(data.get("error"))[:200])
        return 3
    sources = data.get("sources") or []
    for source in sources[:MOST]:
        when = f" ({source['date']})" if source.get("date") else ""
        note = f"{target} is listed in this breach{when}."
        if "@" not in target:
            note += " It could be someone else with the same username."
        emit(breach=source["name"], note=note)
    if sources:
        emit(fields=[f.replace("_", " ") for f in data.get("fields") or []])
    if len(sources) > MOST:
        emit(note=f"Showing the newest {MOST} of {len(sources)} breaches")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
