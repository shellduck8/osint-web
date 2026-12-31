"""Gets likely spellings of the user's own email address from emailGuesser, for OSINT Web.

emailGuesser asks its questions in a terminal, so the answers are typed in for it. Only its guesses are
used: the Skype and Have I Been Pwned pages it checks them on no longer work for scripts. It gets no
network, so it stops there by itself. LeakCheck and Socialscan then tell which guesses are in use.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

NAMES_MOST, USERS_MOST, YEARS_MOST, DOMAINS_MOST, FORMATS_MOST = 200, 400, 300, 500, 1000
USER = re.compile(r"[a-z0-9_][a-z0-9._-]{0,39}")
DOMAIN = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}")
FORMAT = re.compile(r"(?:first!!|last!!|f!!|l!!|[a-z0-9._-])+")
GUESS = re.compile(r"^verifying (\S+@\S+)\.\.\. Good Syntax$", re.M)
COLOUR = re.compile(r"\x1b\[\d+m")
DEAD_END = "http://127.0.0.1:9"  # nothing listens here

# ---------------------------------------------------------------- what the marked accounts say

NAME_KEYS = {"name", "fullname", "full_name", "display_name", "displayname", "real_name"}
BIO_KEYS = {"bio", "description", "about", "headline", "status", "signature"}
BIRTH_KEY = re.compile(r"birth|(^|_)dob($|_)")
MONTH = r"(?:jan|feb|mar|maa|mrt|apr|may|mei|jun|jul|aug|sep|oct|okt|nov|dec)[a-z]*"
DATE = re.compile(r"(?<!\d)(?:\d{1,2}([./-])\d{1,2}\1(\d{4})|(\d{4})-\d{1,2}-\d{1,2}"
                  rf"|\d{{1,2}}(?:st|nd|rd|th)?\s+{MONTH}\.?,?\s+(\d{{4}})|{MONTH}\.?\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+(\d{{4}}))(?!\d)", re.I)
BORN = re.compile(r"(?:\bborn\b|\bbirth(?:day|date)?\b|\bb-?day\b|\bgeboren\b|\bdob\b|🎂|🎈)\D{0,20}(?:\d{1,2}\D{1,3}){0,2}((?:19|20)\d{2})(?!\d)", re.I)


def birth_years(key, text):
    """(year, the words it came from). A loose year in a bio is only used when the text says it is a birthday."""
    hits = [(next(g for g in m.groups()[1:] if g), m[0]) for m in DATE.finditer(text)]
    hits += [(m[1], m[0]) for m in BORN.finditer(text)]
    if BIRTH_KEY.search(key):
        hits += [(year, text) for year in re.findall(r"(?<!\d)(?:19|20)\d{2}(?!\d)", text)]
    return [(year, " ".join(words.split())[:60]) for year, words in hits if 1920 <= int(year) <= time.localtime().tm_year - 5]


def clues(scans, leads=lambda details, user: ()):
    """What is on accounts marked This is mine, each with where it was seen and the web it belongs to.

    Emails and numbers are also the user's when they typed them in or ticked them. leads finds those in details.
    """
    found = {"names": {}, "usernames": {}, "years": {}, "emails": {}, "phones": {}}

    def add(kind, value, where):
        row = found[kind].setdefault(value.lower(), {"value": value, "from": [], "web": user})
        if where not in row["from"]:
            row["from"].append(where)

    for scan in scans:
        removed, marks = scan.get("removed", []), scan.get("marks", {})
        for user, target in scan.get("targets", {}).items():
            kind = "emails" if "@" in user else "phones" if user.startswith("+") else None
            if kind and user.lower() not in removed and marks.get("number|" + user) != "no" and \
                    not target.get("via") and not target.get("guessed"):
                add(kind, user, "typed in")
        for ref, mark in marks.items():
            if mark == "yes" and ref.startswith("number|") and ref[7:].lower() not in removed:
                user = next((u for u, t in scan.get("targets", {}).items()
                             if ref[7:] in json.dumps(list(t.get("sites", {}).values()) + t.get("direct", []))), "")
                add("phones", ref[7:], "ticked as yours")
        for ref, mark in scan.get("marks", {}).items():
            user, _, key = ref.partition("|")
            site = scan.get("targets", {}).get(user, {}).get("sites", {}).get(key)
            if mark != "yes" or not site or user.lower() in removed:
                continue
            if USER.fullmatch(user.lower()):
                add("usernames", user, key)
            elif "@" in user:
                add("emails", user, key)
            shown = list(leads(site.get("details", {}), user)) + [(kind, value) for source, kind, value in
                                                                  scan["targets"][user].get("direct", []) if source == key]
            for kind, value in shown:
                if kind in ("email", "phone") and value.lower() not in removed and marks.get("number|" + value) != "no":
                    add(kind + "s", value, f"{user} on {key}")
            for name, value in site.get("details", {}).items():
                name, value = name.lower().replace(" ", "_"), " ".join(str(value).split())
                if name in NAME_KEYS and len(value) < 60 and split_name(value):
                    add("names", value, f"{user} on {key}")
                elif name.endswith("_username") and USER.fullmatch(value.lower()):
                    add("usernames", value, f"{user} on {key}")
                if name in BIO_KEYS or BIRTH_KEY.search(name):
                    for year, words in birth_years(name, value):
                        add("years", year, f"“{words}”, {user} on {key}")
    return {kind: sorted(rows.values(), key=lambda row: -len(row["from"])) for kind, rows in found.items()}


# ---------------------------------------------------------------- guessing


def split_name(name):
    """José van Dijk becomes jose and vandijk: emailGuesser only accepts plain lowercase letters."""
    name = unicodedata.normalize("NFKD", str(name)).encode("ascii", "ignore").decode().lower()
    words = [w for w in (re.sub(r"[^a-z0-9-]", "", word).strip("-") for word in name.split()) if w]
    if len(words) < 2 or len("".join(words)) > 60:
        return None
    return words[0], "".join(words[1:])


def rows(data, field, split=r"[\s,;]+"):
    return list(dict.fromkeys(p.strip() for p in re.split(split, str(data.get(field) or "")) if p.strip()))


def answers(data):
    """What to type in each run: (name or None, username or None, year or None), domains, extra formats.

    emailGuesser takes one name and one username at a time. Raises ValueError with a message for the user.
    """
    names = rows(data, "names", r"[\n;,]+")
    for name in names:
        if not split_name(name):
            raise ValueError(f"Write a first and last name, in Latin letters: {name[:60]}")
    names = list(dict.fromkeys(split_name(name) for name in names))
    users = list(dict.fromkeys(u.lstrip("@").lower() for u in rows(data, "usernames")))
    for user in users:
        if not USER.fullmatch(user) or user == "no":
            raise ValueError(f"This isn't a username that can be used: {user[:60]}")
    if not names and not users:
        raise ValueError("Pick or type a name or a username first.")
    if len(names) > NAMES_MOST or len(users) > USERS_MOST:
        raise ValueError(f"Use {NAMES_MOST} names and {USERS_MOST} usernames at most.")
    years = rows(data, "years")
    if len(years) > YEARS_MOST or not all(re.fullmatch(r"(19|20)[0-9]{2}", year) for year in years):
        raise ValueError(f"Write birth years with four digits, {YEARS_MOST} at most.")
    domains = list(dict.fromkeys(d.lstrip("@").lower() for d in rows(data, "domains")))
    if not 1 <= len(domains) <= DOMAINS_MOST or not all(len(d) < 100 and DOMAIN.fullmatch(d) for d in domains):
        raise ValueError(f"Fill in 1 to {DOMAINS_MOST} domains, for example gmail.com, outlook.com.")
    formats = [f.lower() for f in rows(data, "formats")]
    if len(formats) > FORMATS_MOST or not all(len(f) <= 60 and FORMAT.fullmatch(f) for f in formats):
        raise ValueError(f"Use {FORMATS_MOST} extra formats at most, made of first!!, last!!, f!!, l!!, letters, "
                         "numbers, dots, dashes and underscores.")
    pairs = [(names[i] if i < len(names) else None, users[i] if i < len(users) else None)
             for i in range(max(len(names), len(users)))]
    return [(name, user, year) for year in years or [None] for name, user in pairs], domains, formats


def run(command, job, domains, formats):
    name, user, year = job
    first, last = name or ("x", "x")  # it can't do without a name; guesses made of this one are dropped below
    lines = [first, last, year or "no", user or "no", "n",  # n: don't look names up on Skype
             *(["y", ",".join(formats)] if formats and name else ["n"]), ",".join(domains)]
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    env.update(HTTP_PROXY=DEAD_END, HTTPS_PROXY=DEAD_END, PYTHONIOENCODING="utf-8")
    with tempfile.TemporaryDirectory() as folder:
        try:
            result = subprocess.run(command, input="\n".join(lines) + "\n", cwd=folder, env=env, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace", timeout=30, check=False)
        except subprocess.TimeoutExpired:
            return []
    # The last question has no line end, so the first guess follows it on the same line.
    found = GUESS.findall(COLOUR.sub("", result.stdout).replace("verifying ", "\nverifying "))
    if name:
        return found
    own = re.compile(re.escape(user) + (rf"[._]?(?:{year}|{year[2:]})" if year else "") + r"@|" + re.escape(user) + "@")
    return [email for email in found if own.match(email)]


def guess(python, script, data):
    """A list of addresses. Raises ValueError for wrong input and OSError when emailGuesser fails."""
    jobs, domains, formats = answers(data)
    with ThreadPoolExecutor(6) as pool:
        found = list(pool.map(lambda job: run([str(python), str(script)], job, domains, formats), jobs))
    emails = list(dict.fromkeys(email for part in found for email in part))
    if not emails:
        raise OSError("emailGuesser gave no guesses")
    return emails


# ---------------------------------------------------------------- checking

CHECKS_MOST, BATCH = 2000, 10
LEAKCHECK = Path(__file__).resolve().parent / "leakcheck_run.py"


def leaked(email):
    """True or False, or None when LeakCheck didn't answer."""
    try:
        result = subprocess.run([sys.executable, str(LEAKCHECK), email], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace", timeout=40, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return '"breach":' in result.stdout if result.returncode == 0 else None


def registered(emails):
    """{email: [sites it is registered on]}. An email is left out when no site gave a real answer."""
    with tempfile.TemporaryDirectory() as folder:
        try:
            subprocess.run(["socialscan", *emails, "--json", "out.json"], cwd=folder, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90, check=False)
            found = json.loads((Path(folder) / "out.json").read_text())
            answers = {email: [row for row in rows if row["success"] == row["valid"] == "True"] for email, rows in found.items()}
            return {email: [row["platform"] for row in rows if row["available"] == "False"]
                    for email, rows in answers.items() if rows}
        except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired):
            return {}


def check(emails, stopped):
    """Yields (email, why it is in use, whether anything answered). LeakCheck allows about one lookup a second."""
    silent = 0  # lookups in a row that LeakCheck didn't answer
    for at in range(0, len(emails), BATCH):
        if stopped():
            return
        batch = emails[at:at + BATCH]
        sites = registered(batch)
        for email in batch:
            if stopped():
                return
            leak = None
            if silent < 5:
                start = time.time()
                leak = leaked(email)
                if leak is None and not stopped():
                    time.sleep(5)
                    leak = leaked(email)
                silent = silent + 1 if leak is None else 0
                time.sleep(max(0, 1.2 - (time.time() - start)))
            why = [f"registered on {', '.join(sites[email])}"] if sites.get(email) else []
            why += ["listed in a data breach"] if leak else []
            yield email, why, leak is not None or email in sites
