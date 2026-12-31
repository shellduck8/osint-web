#!/usr/bin/env python3
"""OSINT Web: runs the installed username, email and phone tools and merges their leads into one graph.

Standard library only. Runs inside WSL and listens on 127.0.0.1 only.
"""
import contextlib
import heapq
import itertools
import json
import os
import random
import re
import shutil
import signal
import string
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import darkweb
import email_guess
import page_links

PORT = int(os.environ.get("OSINT_WEB_PORT", "8765"))
HERE = Path(__file__).resolve().parent
HOME = Path.home() / "osint-launcher"
VENVS = HOME / "venvs"
SCANS = HOME / "scans"
CONTROL_FILE = HOME / "control.json"
CONTROL_MAX_AGE = 7 * 86400
class Slots:
    """Lets a few tools run at the same time. Whoever waits with the lowest rank goes first."""

    def __init__(self, count):
        self.free, self.line, self.order = count, [], itertools.count()
        self.count = count
        self.changed = threading.Condition()

    def resize(self, count):
        """Tools that are already running finish first, so free can be below zero for a while."""
        with self.changed:
            self.free += count - self.count
            self.count = count
            self.changed.notify_all()

    @contextlib.contextmanager
    def take(self, rank=0):
        me = (rank, next(self.order))
        with self.changed:
            heapq.heappush(self.line, me)
            while self.free < 1 or self.line[0] != me:
                self.changed.wait()
            heapq.heappop(self.line)
            self.free -= 1
            self.changed.notify_all()
        try:
            yield
        finally:
            with self.changed:
                self.free += 1
                self.changed.notify_all()


# Tools that check hundreds of sites at once. The internet connection is the limit, not the processor:
# measured with 4 at once, they took three times as long and missed more than half of their results.
# The others only ask a few sites and get their own slots.
HEAVY = {"Sherlock", "Maigret", "User Scanner", "GoSearch", "Naminter", "NExfil", "Blackbird", "Social Analyzer", "Helix"}
HEAVY_SLOTS, LIGHT_SLOTS = Slots(4), Slots(20)
LEADS_AT_ONCE = 10  # followed leads searched at the same time
STARTS_AT_ONCE = 12  # starting points searched at the same time; the rest wait their turn
# Tools that can show an email address or number, or a page that does. The rest only say a name exists.
CONTACT_TOOLS = {"Maigret", "User Scanner", "GoSearch", "Blackbird", "LeakCheck", "Osintgram", "Telerecon", "Keybase",
                 "Helix"}
# The quick pass. Enough to see which accounts lead somewhere; the other tools are kept for the deeper pass.
QUICK_TOOLS = {"Maigret", "Socialscan", "LeakCheck", "Keybase", "Osintgram", "Telerecon"}
# Accounts where people often put contact details. Leads to other sites are skipped in contact-first mode.
CONTACT_SITES = {"github.com", "gitlab.com", "keybase.io", "instagram.com", "facebook.com", "linkedin.com", "telegram",
                 "youtube.com", "soundcloud.com", "x.com", "tiktok.com"}


SPELLINGS, OLD_PAGES = 6, 8  # tried in each round of going even deeper
PAGES_MOST, PAGES_DEEPER = 120, 80  # profiles opened per web, and how many more in a deeper pass


MINUTES, MINUTES_DEEP = 25, 250  # per tool


def time_limit(tool, deep):
    """Seconds. Only these two do more work in a deep scan, so only they get longer."""
    return 60 * (MINUTES_DEEP if deep and tool in ("Maigret", "Social Analyzer") else MINUTES)


def slots(tool):
    return HEAVY_SLOTS if tool in HEAVY else LIGHT_SLOTS


FOLLOW_STEP, FOLLOW_STEP_DEEP = 100, 250  # followed leads before the scan asks whether to go on
USERNAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,39}")
GIVEN = "Instagram link"  # the "tool" behind a profile the user imported
IMPORT_MAX = 999
ADDRESS = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+-]{0,63}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
PHONE = re.compile(r"\+[1-9]\d{6,14}")
BLACKBIRD = HOME / "src" / "blackbird"
TELERECON = HOME / "src" / "telerecon"
OSINTGRAM = HOME / "src" / "osintgram"
EMAIL_GUESSER = HOME / "src" / "emailguesser" / "emailGuesser.py"
INSTAGRAM_SESSION = OSINTGRAM / "config" / "instagrapi_session.json"
TELEGRAM_FILES = [TELERECON / "session_name.session", TELERECON / "details.py"]
EXIT_STATES = {0: "done", 3: "noanswer", 4: "setup"}  # used by phone_run.py and account_run.py
JSON_TOOLS = {"Ignorant", "Mr.Holmes", "phonsint", "Osintgram", "Telerecon", "LeakCheck", "Keybase", "mosint", "Other spellings"}
TOOLS_MANIFEST = os.environ.get("TOOLS_MANIFEST")
ADAPTER_FLAGS = {"json", "contact", "quick"}
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]")
TREE = re.compile(r"^[\s│|]*[├└][─\s]*([A-Za-z][\w .-]*?)\s*:\s*(.*)$")
URL = re.compile(r"https?://[^\s\"'<>\[\]]+")

# ---------------------------------------------------------------- tools


def venv(name, exe=None):
    return str(VENVS / name / "bin" / (exe or name))


def load_tools_manifest():
    if not TOOLS_MANIFEST:
        return {}
    with open(TOOLS_MANIFEST, encoding="utf-8") as manifest_file:
        manifest = json.load(manifest_file)
    if not isinstance(manifest, dict):
        raise ValueError("TOOLS_MANIFEST must contain an object mapping tool names to adapters")
    adapters = {}
    for name, entry in manifest.items():
        if not isinstance(name, str) or not name or not isinstance(entry, dict):
            raise ValueError("Each TOOLS_MANIFEST entry must map a tool name to an object")
        kind = entry.get("kind")
        template = entry.get("argv_template")
        timeout = entry.get("timeout_s")
        flags = entry.get("flags", [])
        interpreter = entry.get("interpreter")
        if kind not in ("email", "username", "both"):
            raise ValueError(f"{name}: kind must be email, username, or both")
        if not isinstance(template, list) or len(template) < 3 or \
                not all(isinstance(part, str) for part in template) or \
                template.count("{target}") != 1 or template.index("{target}") < 2 or \
                not template[template.index("{target}") - 1].startswith("-") or \
                not template[0] or "{target}" in template[0]:
            raise ValueError(f"{name}: argv_template must include [runner, ..., argument flag, '{{target}}', ...]")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout < 1:
            raise ValueError(f"{name}: timeout_s must be a positive integer")
        if not isinstance(flags, list) or not all(isinstance(flag, str) and flag in ADAPTER_FLAGS for flag in flags):
            raise ValueError(f"{name}: flags may contain only json, contact, and quick")
        if "interpreter" in entry:
            if not isinstance(interpreter, str) or not interpreter:
                raise ValueError(f"{name}: interpreter must be a non-empty path or executable name")
            interpreter_path = Path(interpreter)
            if interpreter_path.is_file():
                interpreter = str(interpreter_path.resolve())
            else:
                interpreter = shutil.which(interpreter)
                if interpreter is None:
                    raise ValueError(f"{name}: interpreter must be an existing file or executable on PATH")
        cwd = entry.get("cwd", ".")
        if not isinstance(cwd, str) or Path(cwd).is_absolute():
            raise ValueError(f"{name}: cwd must be a relative path under ~/osint-launcher/src")
        src = HOME / "src"
        resolved_cwd = (src / cwd).resolve()
        try:
            resolved_cwd.relative_to(src.resolve())
        except ValueError:
            raise ValueError(f"{name}: cwd must stay under ~/osint-launcher/src") from None
        runner = Path(template[0])
        if not runner.is_absolute():
            local_runner = (resolved_cwd / runner).resolve()
            runner = local_runner if local_runner.is_file() else Path(shutil.which(template[0]) or local_runner)
        target_index = template.index("{target}")
        adapters[name] = {
            "kind": kind, "runner": str(runner.resolve()), "cwd": str(resolved_cwd),
            "timeout_s": timeout, "mode": template[target_index - 1],
            "before_args": template[1:target_index - 1], "args": template[target_index + 1:],
            "interpreter": interpreter, "flags": set(flags),
        }
    return adapters


try:
    ADAPTERS = load_tools_manifest()
except (OSError, RuntimeError, ValueError) as error:
    print(f"TOOLS_MANIFEST: {error}", file=sys.stderr, flush=True)
    ADAPTERS = {}
for _adapter_name, _adapter in ADAPTERS.items():
    if "json" in _adapter["flags"]:
        JSON_TOOLS.add(_adapter_name)
    if "contact" in _adapter["flags"]:
        CONTACT_TOOLS.add(_adapter_name)
    if "quick" in _adapter["flags"]:
        QUICK_TOOLS.add(_adapter_name)


def adapter_commands(user, email):
    kind = "email" if email else "username"
    commands = {}
    for name, adapter in ADAPTERS.items():
        if adapter["kind"] not in (kind, "both"):
            continue
        commands[name] = [
            sys.executable, str(HERE / "adapter_shim.py"),
            "--runner", adapter["runner"], "--cwd", adapter["cwd"],
            "--timeout", str(adapter["timeout_s"]), "--mode", adapter["mode"], user,
        ]
        if adapter["interpreter"]:
            commands[name].extend(["--interpreter", adapter["interpreter"]])
        for arg in adapter["before_args"]:
            commands[name].append("--before-arg=" + arg.replace("{target}", user))
        for arg in adapter["args"]:
            commands[name].append("--arg=" + arg.replace("{target}", user))
    return commands


def tool_commands(user, deep):
    """Every command is an argument list, never a shell string."""
    if user.startswith("+"):
        return {
            "Mr.Holmes": [venv("phone", "python"), str(HERE / "phone_run.py"), "holmes", user],
            "Ignorant": [venv("phone", "python"), str(HERE / "phone_run.py"), "ignorant", user],
            "phonsint": [venv("phonsint", "python"), str(HERE / "phone_run.py"), "phonsint", user],
        }
    if "@" in user:
        return {
            "Holehe": [venv("holehe", "python"), str(HERE / "holehe_run.py"), user],
            "User Scanner": [venv("user-scanner"), "-e", user, "-v", "-t", "8"],
            "Blackbird": [venv("blackbird", "python"), "blackbird.py", "-e", user, "--timeout", "10"],
            "Socialscan": ["socialscan", user, "--json", "out.json"],
            "LeakCheck": ["python3", str(HERE / "leakcheck_run.py"), user],
            "mosint": ["python3", str(HERE / "mosint_run.py"), venv("mosint"), user],
            **adapter_commands(user, True),
        }
    return {
        "Sherlock": ["sherlock", user, "--print-found", "--no-color", "--timeout", "10"],
        "Maigret": [venv("maigret"), user, "--top-sites", "3000" if deep else "500",
                    "--timeout", "10", "--retries", "0", "--no-recursion",
                    "--no-color", "--no-progressbar"],
        "User Scanner": [venv("user-scanner"), "-u", user, "-v", "-t", "8"],
        "GoSearch": ["gosearch", "-u", user, "-nfp", "-t", "150s", "-o", "."],
        "Naminter": [venv("naminter"), "-u", user, "--filter-exists", "--no-color",
                     "--no-progressbar", "--timeout", "10"],
        "NExfil": [venv("nexfil"), "-u", user, "-t", "8"],
        "Blackbird": [venv("blackbird", "python"), "blackbird.py", "-u", user, "--timeout", "10"],
        "Socialscan": ["socialscan", user, "--show-urls", "--json", "out.json"],
        "Social Analyzer": [venv("social-analyzer", "python"), "-m", "social-analyzer",
                            "--username", user, "--mode", "fast", "--output", "json",
                            "--filter", "good", "--profiles", "detected",
                            "--top", "400" if deep else "100"],
        "LeakCheck": ["python3", str(HERE / "leakcheck_run.py"), user],
        "Keybase": ["python3", str(HERE / "keybase_run.py"), user],
        "Helix": [venv("helix", "helix-osint"), user, "--quick", "--json", "--no-browser", "--no-menu", "--no-timeline",
                  "--no-recover", "--output", "out"],
        "Osintgram": [venv("osintgram", "python"), str(HERE / "account_run.py"), "osintgram", user],
        "Telerecon": [venv("telerecon", "python"), str(HERE / "account_run.py"), "telerecon", user],
        **adapter_commands(user, False),
    }


CONTROLLED = ["Sherlock", "GoSearch", "Naminter", "NExfil", "User Scanner", "Maigret", "Blackbird"]
CONTROLLED_EMAIL = ["Holehe", "User Scanner", "Blackbird"]


def spellings(user, names):
    """Other ways the same person may have written this username, likeliest first."""
    user = user.lower()
    parts = [p for p in re.split(r"[._-]+", user) if p]
    bare = re.sub(r"\d+$", "", user).rstrip("._-")
    words = [p for p in re.split(r"[._-]+", bare) if p]
    rows = [sep.join(parts) for sep in ("", "_", ".", "-")] + [bare] + [sep.join(words) for sep in ("", "_", ".")]
    for name in names:
        name = re.findall(r"[a-z0-9]+", name.lower())
        if len(name) > 1:
            rows += [sep.join(name) for sep in ("", ".", "_")]
    if len(words) > 1:
        rows += [sep.join(reversed(words)) for sep in ("", ".", "_")]
    rows += [user + "_", "_" + user, user + "1", "the" + bare, "real" + bare, "its" + bare, "im" + bare, bare + "official"]
    return [row for row in dict.fromkeys(rows) if row != user and len(row) > 4 and USERNAME.fullmatch(row)]


def control_name(tool, email):
    return f"{tool} (email)" if email else tool


def installed(cmd):
    return shutil.which(cmd[0]) is not None


# ---------------------------------------------------------------- site helpers

ALIASES = {"twitter.com": "x.com", "mobile.twitter.com": "x.com", "old.reddit.com": "reddit.com",
           "t.me": "telegram", "bsky.social": "bsky.app", "steamcommunity.com": "steam"}

CATEGORIES = {
    "Social": "x.com facebook instagram tiktok snapchat threads mastodon bsky linkedin reddit "
              "tumblr pinterest vk.com ok.ru gab gettr telegram kik clubhouse linktr about.me "
              "ask.fm quora keybase discord disqus gravatar minds truthsocial weibo myspace",
    "Coding": "github gitlab bitbucket stackoverflow npmjs pypi docker codepen replit kaggle "
              "hackerrank leetcode codewars codeforces dev.to huggingface nuget sourceforge "
              "gitee codeberg hackerone bugcrowd geeksforgeeks cssbattle kattis launchpad "
              "rubygems packagist codecademy hackaday threejs tryhackme hackthebox apple.com",
    "Gaming": "steam roblox chess.com lichess twitch minecraft namemc osu.ppy epicgames xbox "
              "playstation psn runescape speedrun itch.io kongregate newgrounds nexusmods "
              "boardgamegeek faceit fortnite op.gg curseforge modrinth gamespot tracker.gg "
              "gaiaonline scratch.mit planetminecraft",
    "Music & video": "soundcloud spotify last.fm bandcamp youtube vimeo dailymotion mixcloud "
                     "genius audiojungle bandlab letterboxd trakt myanimelist anilist "
                     "reverbnation smule 9gag imgur giphy tenor rumble kick.com imdb",
    "Creative": "behance dribbble deviantart artstation flickr 500px unsplash wattpad medium "
                "wordpress blogspot blogger substack patreon livejournal inkitt vsco sketchfab "
                "archiveofourown figma canva",
    "Shopping & money": "ebay etsy amazon poshmark gumroad cash.app paypal venmo ko-fi depop "
                        "buymeacoffee redbubble vinted fiverr freelancer upwork opensea producthunt",
}
ADULT = re.compile(r"porn|xxx|sex|nsfw|xhamster|xvideos|onlyfans|fansly|chaturbate|cam4|bdsm|"
                   r"fetlife|adult|escort|erome|redtube|youporn|motherless|hentai|rule34")
HEADINGS = {"SOCIAL": "Social", "DEV": "Coding", "CREATIVE": "Creative", "GAMING": "Gaming",
            "ENTERTAINMENT": "Music & video", "MUSIC": "Music & video", "SHOPPING": "Shopping & money",
            "FINANCE": "Shopping & money", "ADULT": "Adult"}


def site_key(url, user):
    host = (urlparse(url).hostname or "").lower()
    host = re.sub(r"^(www|m|api|en|mobile)\.", "", host)
    prefix = user.lower() + "."
    if host.startswith(prefix) and "." in host[len(prefix):]:  # luca.tumblr.com, but not luca.dev
        host = host[len(prefix):]
    return ALIASES.get(host, host)


def blackbird_pages():
    """Blackbird prints API addresses. Its own site list also has the readable profile pages."""
    try:
        rows = json.loads((BLACKBIRD / "data" / "wmn-data.json").read_text())["sites"]
        return {row["name"]: row["uri_pretty"] for row in rows if row.get("uri_pretty")}
    except (OSError, ValueError, KeyError):
        return {}


def categorise(key, hint=None):
    if ADULT.search(key):
        return "Adult"
    for category, words in CATEGORIES.items():
        for word in words.split():
            if key == word or key.startswith(word + ".") or ("." + word) in ("." + key):
                return category
    return hint or "Forums & other"


# ---------------------------------------------------------------- lead extraction

NAME_KEYS = {"name", "fullname", "full_name", "display_name", "displayname", "nickname", "real_name"}
PLACE_KEYS = {"location", "current_location", "city", "country", "hometown"}
LINK_KEYS = {"blog", "blog_url", "website", "links", "link", "external_url", "homepage", "url",
             "social_links", "bio_links", "website_url", "links_on_page", "old_links_on_page"}
HIDDEN_KEYS = {"_extractor", "node_id"}
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]*[A-Za-z]")
EMPTY = {"", "none", "null", "false", "[]", "{}", "n/a", "unknown", "not found"}
HANDLE_HOSTS = {"x.com", "github.com", "instagram.com", "reddit.com", "tiktok.com", "twitch.tv",
                "youtube.com", "soundcloud.com", "telegram", "facebook.com", "gitlab.com",
                "threads.net", "threads.com", "linkedin.com", "bsky.app"}
NOT_HANDLES = set("about login signin signup join register home explore search settings privacy terms tos help "
                  "support contact share sharer sharer.php intent watch feed features pricing security jobs careers "
                  "press blog legal policies business ads advertise developers download app apps directory hashtag "
                  "topics trending collections marketplace sponsors orgs groups pages events profile.php embed "
                  "playlist results discover stream upload i p tv reel reels share.php joinchat company".split())
# Pages people use to list their accounts. Other big sites are covered by the username tools.
LINK_PAGES = {"linktr.ee", "beacons.ai", "bio.link", "about.me", "lnk.bio", "solo.to", "allmylinks.com", "carrd.co"}


def handle_from(url):
    if site_key(url, "") not in HANDLE_HOSTS:
        return None
    parts = [p for p in urlparse(url).path.split("/") if p]
    if parts and parts[0] in ("user", "u", "in", "profile", "c") and len(parts) > 1:
        parts = parts[1:]
    if len(parts) != 1:
        return None
    handle = parts[0].lstrip("@").removesuffix(".bsky.social")
    return handle if USERNAME.fullmatch(handle) and handle.lower() not in NOT_HANDLES else None


PHONE_KEY = re.compile(r"(^|_)(phone|phones|mobile|telephone|tel|whatsapp|cellphone)(_?number)?$|^phonenumber$")
PHONE_LINK = re.compile(r"(?:wa\.me/|whatsapp\.com/send/?\?phone=|tel:)(\+?\d{8,15})", re.I)
PHONE_INTL = re.compile(r"(?<![\w+])(?:\+|00)[1-9](?:[\s().-]{0,3}\d){7,14}(?![\w])")
PHONE_LABEL = re.compile(r"\b(?:phone|tel|telephone|mobile|call|whatsapp|sms)\b[\s:.]*(\(?\d(?:[\s().-]{0,3}\d){7,14})(?!\w)", re.I)


def phones_from(key, value):
    """Numbers a tool reported in full. Masked ones (+31 6 ****12) are never completed."""
    found = ["+" + n.lstrip("+") for n in PHONE_LINK.findall(value)]
    text = URL.sub(" ", value)
    if PHONE_KEY.search(key):
        if re.fullmatch(r"[+\d\s().-]+", text):
            found.append(text)
    else:
        found += PHONE_INTL.findall(text) + PHONE_LABEL.findall(text)
    for number in found:
        digits = re.sub(r"\D", "", number.replace("(0)", ""))
        if number.strip().startswith("+"):
            digits = "+" + digits
        elif digits.startswith("00"):
            digits = "+" + digits[2:]
        if 8 <= len(digits.lstrip("+")) <= 15:
            yield digits


def leads_from(details, user):
    """Yield (kind, value) pairs worth drawing as their own node."""
    for key, value in details.items():
        k, v = key.lower().replace(" ", "_"), str(value).strip()
        if v.lower() in EMPTY:
            continue
        if k in NAME_KEYS and v.lower() not in (user.lower(), "no title") and len(v) < 60:
            yield "name", v
        elif k in PLACE_KEYS and 2 < len(v) < 80:
            yield "place", v
        elif k in ("image", "avatar", "avatar_url"):
            if not re.search(r"default|missing|placeholder|/letter/|logo|/aero-v1/", v):
                yield "avatar", v
        if PHONE_KEY.search(k) or k in LINK_KEYS or k in ("bio", "description", "about", "headline", "status"):
            for phone in phones_from(k, v):
                yield "phone", phone
        if "email" in k or k in ("bio", "description", "about"):
            for email in EMAIL.findall(v):
                yield "email", email.lower()
        if k in LINK_KEYS or k in ("bio", "description", "about"):
            for link in URL.findall(v):
                link = link.rstrip(".,;)/")
                if PHONE_LINK.search(link):
                    continue
                handle = handle_from(link)
                if handle:
                    if handle.lower() != user.lower():
                        yield "username", handle
                else:
                    yield "link", link
        if k.endswith("_username") and v.lower() != user.lower() and USERNAME.fullmatch(v):
            yield "username", v


# ---------------------------------------------------------------- parsers


class Parser:
    """Turns tool output lines into sites, breaches and direct leads."""

    def __init__(self, tool, user, sink):
        self.tool, self.user, self.sink = tool, user, sink
        self.last = None
        self.hint = None
        self.section = None
        self.subject = None
        self.pages = blackbird_pages() if tool == "Blackbird" else {}

    def site(self, url, hint=None):
        url = url.rstrip(".,;)")
        key = site_key(url, self.user)
        if key == "cavalier.hudsonrock.com":  # a breach lookup, not an account
            self.last = None
        elif "." in key or key in ("telegram", "steam"):
            self.last = key
            self.sink.add_site(self.tool, self.user, key, url, hint)

    def report(self, line):
        """Rows from phone_run.py and account_run.py."""
        try:
            row = json.loads(line)
        except ValueError:
            return
        if "site" in row:
            self.site(row["site"])
            if self.last:
                for name, value in row.get("details", {}).items():
                    self.sink.add_detail(self.user, self.last, name, value)
                if row.get("false"):
                    self.sink.add_false(self.tool, self.user, self.last)
        elif "breach" in row:
            self.sink.add_breach(self.user, row["breach"], self.user, row.get("note", ""), self.tool)
        elif "fields" in row:
            self.sink.add_exposed(self.user, self.user, ", ".join(row["fields"]))
        elif "maybe" in row:
            self.sink.add_maybe(self.user, row["maybe"], row["url"], row["why"])
        elif "note" in row:
            self.sink.add_note(self.tool, self.user, row["note"])
        else:
            self.sink.add_about(self.user, row.get("facts", {}), row.get("search"))

    def feed(self, raw):
        line = ANSI.sub("", raw).rstrip()
        if line.strip():
            if self.tool in JSON_TOOLS:
                self.report(line)
            elif self.tool == "GoSearch":
                self.gosearch(line)
            else:
                self.generic(line)

    def generic(self, line):
        tree = TREE.match(line)
        if tree and self.tool in ("Maigret", "User Scanner"):
            if self.last:
                self.sink.add_detail(self.user, self.last, tree[1].strip(), tree[2].strip())
            return
        stripped = line.strip()
        if self.tool in ("Sherlock", "Maigret", "Naminter"):
            match = re.match(r"^(?:\[\+\] [^:]+:|\+ \[.*?\]) *(https?://\S+)", stripped)
            if match:
                self.site(match[1])
        elif self.tool == "User Scanner":
            heading = re.match(r"^== (\w+).* SITES ==", stripped)
            if heading:
                self.hint = HEADINGS.get(heading[1])
            elif stripped.startswith("[✔]"):
                self.last = None
                match = URL.search(stripped)
                if match and re.search(r": (Found|Registered)$", stripped):
                    self.site(match[0], self.hint)
        elif self.tool == "Holehe":
            match = re.fullmatch(r"\[\+\] ([\w.-]+)", stripped)
            if match:
                self.site("https://" + match[1])
        elif self.tool == "Blackbird":
            match = re.match(r"^✔\S*\s+\[(.+?)\]\s*(https?://\S+)", stripped)
            field = re.match(r"^➡\s+([\w ]+?):\s*(.+)$", stripped)
            if match:
                page = self.pages.get(match[1], match[2]).replace("{account}", self.user)
                if "@" in self.user:  # only the site itself is useful for an email check
                    page = "https://" + re.sub(r"^(api|auth\.services|seguro|spclient\.wg)\.", "",
                                               urlparse(match[2]).hostname or "")
                self.site(page)
            elif field and self.last:
                self.sink.add_detail(self.user, self.last, field[1], field[2])
        elif self.tool == "NExfil":
            for url in URL.findall(line):
                if self.user.lower() in url.lower():
                    self.site(url)

    def gosearch(self, line):
        """Keeps breach names and exposed field types only.

        GoSearch also prints IPs, logins, computer names and partial passwords that usually
        belong to strangers with the same username. Those are deliberately dropped.
        """
        text = line.strip()
        if text.startswith("[+]"):
            self.section = self.subject = self.last = None
            if "Identity proof" in text:
                self.section = "proof"
            elif "leak(s) for" in text:
                self.section = "leak"
                self.subject = re.search(r"leak\(s\) for (\S+?):?(?:\s|$)", text)[1]
            elif "info-stealer" in text:
                count = re.search(r"Found (\d+)", text)
                self.sink.add_breach(self.user, "Info-stealer malware logs", self.user,
                                     f"{count[1] if count else 'Some'} infected device record(s) "
                                     "mention this username")
            elif "Keybase username" in text:
                self.section = "keybase"
                self.site(f"https://keybase.io/{self.user}")
            elif "GitHub username" in text:
                self.section = "github"
                self.site(f"https://github.com/{self.user}")
            elif re.search(r"Found \d+ sites", text):
                self.section = "sites"
            return
        if self.section == "sites":
            match = URL.search(text)
            if match:
                self.site(match[0])
        elif self.section == "proof":
            match = re.match(r"^(\w+)\s*:\s*(\S+)\s*\((https?://[^)]+)\)", text)
            if match:
                kind = "link" if match[1] in ("dns", "http", "https", "generic_web_site") else "username"
                self.sink.add_direct(self.user, "keybase.io", kind,
                                     match[3] if kind == "link" else match[2])
        elif self.section == "leak":
            match = re.search(r"Source:\s*(.+)$", text)
            if match and match[1].strip(" ()"):
                self.sink.add_breach(self.user, match[1].replace(" ()", "").strip(), self.subject, "")
            elif text.startswith("Exposed:"):
                self.sink.add_exposed(self.user, self.subject, text[8:].strip())
        elif self.section in ("keybase", "github") and self.last:
            match = re.match(r"^(?::: \d+ ::\s*)?([A-Z][\w ]+?)\s*:\s+(.+)$", text)
            if match:
                self.sink.add_detail(self.user, self.last, match[1], match[2])

    def finish(self, folder, output):
        if self.tool == "Socialscan":
            try:
                rows = json.loads((folder / "out.json").read_text())[self.user]
            except (OSError, ValueError, KeyError):
                return
            for row in rows:
                if row["success"] == row["valid"] == "True" and row["available"] == "False":
                    self.site(row.get("link") or f"https://{row['platform'].lower()}.com")
        elif self.tool == "Helix":
            self.helix(folder, output)
        elif self.tool == "Social Analyzer":
            start = output.find("{")
            try:
                data = json.JSONDecoder().raw_decode(output[start:])[0] if start >= 0 else {}
            except ValueError:
                return
            for row in data.get("detected") or []:
                if row.get("link"):
                    self.site(row["link"])


    def helix(self, folder, output):
        """Helix checks each account against made-up names itself, and groups the ones that agree."""
        try:
            data = json.loads(output[output.index("{"):])
            pages = {row["url"]: row for file in (folder / "out").glob("*.json")
                     for row in json.loads(file.read_text()).get("found") or []}
        except (OSError, ValueError, KeyError):
            return
        for account in data.get("accounts") or []:
            self.site(account["url"])
            if self.last:
                links = pages.get(account["url"], {}).get("bio_links") or {}
                urls = [HELIX_LINKS[k] + str(v).lstrip("@") for k, v in links.items()
                        if k in HELIX_LINKS and USERNAME.fullmatch(str(v).lstrip("@"))]
                self.sink.add_detail(self.user, self.last, "bio_links", " ".join(urls))
        for person in (data.get("people") or {}).get("people") or []:
            if len(person.get("accounts") or []) < 2:
                continue  # an account that agrees with nothing
            for account in person["accounts"]:
                self.last = None
                self.site(account["url"])
                if self.last:
                    says = account.get("says") or {}
                    self.sink.add_detail(self.user, self.last, "fullname", str(says.get("name") or ""))
                    self.sink.add_detail(self.user, self.last, "location", str(says.get("place") or ""))
                    self.sink.add_detail(self.user, self.last, "probably_the_same_person", "; ".join(account.get("why") or []))


HELIX_LINKS = {"twitter": "https://x.com/", "x": "https://x.com/", "instagram": "https://instagram.com/",
               "github": "https://github.com/", "youtube": "https://youtube.com/@", "tiktok": "https://tiktok.com/@",
               "facebook": "https://facebook.com/", "linkedin": "https://linkedin.com/in/", "twitch": "https://twitch.tv/",
               "soundcloud": "https://soundcloud.com/", "reddit": "https://reddit.com/user/", "telegram": "https://t.me/"}


def run_tool(cmd, parser, limit, register, stopped):
    """Stream a tool's output through its parser. Returns done, partial, failed or stopped."""
    folder = Path(tempfile.mkdtemp(prefix="osintweb-"))
    env = dict(os.environ, PYTHONUNBUFFERED="1", COLUMNS="500", TERM="dumb", NO_COLOR="1")
    timed_out = threading.Event()
    try:
        proc = subprocess.Popen(cmd, cwd=BLACKBIRD if parser.tool == "Blackbird" else folder, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                start_new_session=True)
        register(proc)

        def expire():
            timed_out.set()
            kill(proc)

        timer = threading.Timer(limit, expire)
        timer.start()
        text, buffer = [], b""
        try:
            while chunk := os.read(proc.stdout.fileno(), 65536):
                if parser.tool in ("Social Analyzer", "Helix"):
                    text.append(chunk)
                buffer += chunk
                *lines, buffer = re.split(rb"[\r\n]", buffer)
                for line in lines:
                    parser.feed(line.decode("utf-8", "replace"))
            parser.feed(buffer.decode("utf-8", "replace"))
            proc.wait()
        finally:
            timer.cancel()
        parser.finish(folder, b"".join(text).decode("utf-8", "replace"))
        if stopped():
            return "stopped"
        if timed_out.is_set():
            return "partial"
        if parser.tool in JSON_TOOLS:
            return EXIT_STATES.get(proc.returncode, "failed")
        return "done" if proc.returncode == 0 else "failed"
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def kill(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


# ---------------------------------------------------------------- false-positive control


class Control:
    """Sites that 'find' a random made-up username cannot be trusted for that tool."""

    def __init__(self):
        self.lock = threading.Lock()
        self.busy = set()
        try:
            self.data = json.loads(CONTROL_FILE.read_text())
        except (OSError, ValueError):
            self.data = {}

    def bad(self, tool, key):
        return key in self.data.get(tool, {}).get("sites", ())

    def claim(self, tool):
        with self.lock:
            fresh = time.time() - self.data.get(tool, {}).get("time", 0) < CONTROL_MAX_AGE
            if fresh or tool in self.busy:
                return False
            self.busy.add(tool)
            return True

    def release(self, tool, sites=None):
        with self.lock:
            self.busy.discard(tool)
            if sites is not None:
                self.data[tool] = {"time": time.time(), "sites": sorted(sites)}
                CONTROL_FILE.write_text(json.dumps(self.data))


class ControlSink:
    def __init__(self):
        self.sites = set()

    def add_site(self, tool, user, key, url, hint):
        self.sites.add(key)

    def add_detail(self, *args):
        pass

    add_breach = add_exposed = add_direct = add_detail


CONTROL = None

# ---------------------------------------------------------------- scans


class Scan:
    def __init__(self, saved=None):
        self.lock = threading.RLock()
        self.procs = set()
        self.stop_flag = False
        self.rev = 0
        data = saved or {}
        self.id = data.get("id") or time.strftime("%Y%m%d-%H%M%S-") + "".join(random.choices(string.ascii_lowercase, k=4))
        self.created = data.get("created") or time.time()
        self.deep = data.get("deep", False)
        self.targets = data.get("targets", {})
        self.marks = data.get("marks", {})
        self.removed = data.get("removed", [])  # webs and leads the user took off the graph
        self.auto = data.get("auto", False)  # treat every account that isn't marked as the user's
        self.limit = data.get("limit") or 0
        self.capped = False
        for user in [u for u, t in self.targets.items() if t.get("queued")]:
            del self.targets[user]  # never started, so it is a waiting lead again
        self.optimize = data.get("optimize", True)  # contact details first, skip dead ends
        self.turn, self.starts = threading.Semaphore(LEADS_AT_ONCE), threading.Semaphore(STARTS_AT_ONCE)
        self.active = 0
        self.guessing = None  # the last check of guessed email addresses

    # sink interface used by the parsers
    def add_site(self, tool, user, key, url, hint):
        with self.lock:
            sites = self.targets[user]["sites"]
            if tool != "Blackbird" and key in sites and sites[key]["tools"] == ["Blackbird"]:
                sites[key]["url"] = url  # other tools link to nicer pages
            site = sites.setdefault(key, {"url": url, "tools": [], "details": {}, "hint": None})
            if tool not in site["tools"]:
                site["tools"].append(tool)
            site["hint"] = site["hint"] or hint
            self.rev += 1

    def add_detail(self, user, key, name, value):
        with self.lock:
            site = self.targets[user]["sites"].get(key)
            if site and value and name.lower().replace(" ", "_") not in HIDDEN_KEYS and len(site["details"]) < 40:
                site["details"].setdefault(name, value[:600])
                self.rev += 1

    def add_breach(self, user, source, subject, note, tool="GoSearch"):
        with self.lock:
            breach = self.targets[user]["breaches"].setdefault(source, {"subjects": [], "note": note})
            tools = breach.setdefault("tools", [])
            if tool not in tools:
                tools.append(tool)
            if subject and subject not in breach["subjects"]:
                breach["subjects"].append(subject)
            self.rev += 1

    def add_exposed(self, user, subject, fields):
        with self.lock:
            exposed = self.targets[user]["exposed"]
            exposed[subject] = ", ".join(filter(None, (exposed.get(subject), fields)))
            self.rev += 1

    def add_direct(self, user, key, kind, value):
        with self.lock:
            entry = [key, kind, value]
            if entry not in self.targets[user]["direct"]:
                self.targets[user]["direct"].append(entry)
                self.rev += 1

    def add_false(self, tool, user, key):
        with self.lock:
            self.targets[user]["sites"][key].setdefault("false", []).append(tool)
            self.rev += 1

    def add_note(self, tool, user, note):
        with self.lock:
            self.targets[user].setdefault("notes", {})[tool] = note
            self.rev += 1

    def add_maybe(self, user, name, url, why):
        """An account under another spelling that may be the user's. It waits for them."""
        with self.lock:
            row = self.targets[user].setdefault("maybe", {}).setdefault(name, {"accounts": [], "no": False})
            row["accounts"].append({"url": url, "site": site_key(url, name), "why": why})
            self.rev += 1

    def add_about(self, user, facts, search):
        with self.lock:
            about = self.targets[user].setdefault("about", {"facts": {}, "searches": []})
            about["facts"].update({k: v for k, v in facts.items() if v})
            if search:
                about["searches"].append(search)
            self.rev += 1

    # running
    def add_target(self, user, via=None):
        """via says how a followed lead was found: {"from": [refs], "sites": [linked sites], "hop": n}."""
        with self.lock:
            if not via and user.lower() in self.removed:  # asked for again
                self.removed.remove(user.lower())
                self.rev += 1
            if any(user.lower() == t.lower() for t in self.targets):
                return
            if not via:
                self.stop_flag = False
            self.targets[user] = {"sites": {}, "breaches": {}, "exposed": {}, "direct": [], "tools": {}}
            if via:
                self.targets[user].update(via=via, queued=True)
            commands = tool_commands(user, self.deep and not via)
            for tool, cmd in commands.items():
                self.targets[user]["tools"][tool] = {"state": "queued" if installed(cmd) else "missing", "secs": 0}
            self.active += 1
            self.rev += 1
        threading.Thread(target=self._run_target, args=(user, commands), daemon=True).start()

    def check_guesses(self, emails):
        """Finds out which guessed addresses are in use, and gives each of those its own web."""
        with self.lock:
            if self.guessing and self.guessing["running"]:
                return False
            if not self.active:
                self.stop_flag = False
            self.active += 1
            self.guessing = row = {"running": True, "total": len(emails), "checked": [], "hits": [], "unsure": 0, "silent": []}
            self.rev += 1

        def run():
            try:
                for email, why, answered in email_guess.check(emails, lambda: self.stop_flag):
                    with self.lock:
                        row["checked"].append(email)
                        if not answered:
                            row["unsure"] += 1
                            row["silent"].append(email)
                        if why and not self.stop_flag:
                            row["hits"].append(email)
                            if email not in self.removed and all(email != t.lower() for t in self.targets):
                                self.add_target(email)
                                self.targets[email]["guessed"] = True
                                self.add_note("emailGuesser", email, "This address was guessed. It is " + " and ".join(why) +
                                              ", but it can belong to someone else.")
                        self.rev += 1
            except Exception as error:
                print(f"guesses: {error!r}", flush=True)
            finally:
                with self.lock:
                    row["running"] = False
                self._finished()

        threading.Thread(target=run, daemon=True).start()
        return True

    def add_mention(self, web, hit, extra=None):
        """Draws a dark web hit, and an email address or number in it. Nothing is looked up or opened."""
        with self.lock:
            user = next((u for u in self.targets if u.lower() == hit["target"].lower()), None) or \
                next((u for u in self.targets if u.lower() == web.lower()), None)
            if user is None:
                if hit["kind"] == "names":
                    raise ValueError("Open the scan that this name comes from first.")
                user = hit["target"]
                self.targets[user] = {"sites": {}, "breaches": {}, "exposed": {}, "direct": [], "tools": {}, "guessed": True}
            self.removed = [value for value in self.removed if value != user.lower()]
            sites = self.targets[user]["sites"]
            key = next((k for k, site in sites.items() if site.get("dark") and site["url"] == hit["url"]), None)
            if key is None:
                name = " ".join(hit["title"].replace("|", " ").split())[:60] or "Dark web page"
                key = next(k for k in itertools.chain([name], (f"{name} ({n})" for n in itertools.count(2))) if k not in sites)
                # read and archived: it counts as opened, so that no tool ever visits the page without Tor
                sites[key] = {"url": hit["url"], "tools": ["LeakRecon"], "hint": None, "dark": True, "read": True, "archived": True,
                              "details": {"searched for": hit["target"], "text": hit["text"][:600], "source": hit["source"]}}
            if extra:
                self.add_direct(user, key, *extra)
            self.rev += 1
        self.save()

    def add_instagram(self, handle, name):
        """Adds an Instagram profile as its own starting point.

        Profiles imported together aren't assumed to belong to the same person, or to the user.
        """
        with self.lock:
            self.add_target(handle)
            user = next(t for t in self.targets if t.lower() == handle.lower())
            self.add_site(GIVEN, user, "instagram.com", f"https://www.instagram.com/{handle}/", None)
            if name and name.lower() != handle.lower():
                self.add_detail(user, "instagram.com", "name", name)

    def _run_target(self, user, commands):
        try:
            via = self.targets[user].get("via")
            if via:
                with self.turn:
                    with self.lock:
                        go = not self.stop_flag and user.lower() not in self.removed and any(self._may_follow(ref, user) for ref in via["from"])
                        if go:
                            del self.targets[user]["queued"]
                        else:  # stopped, or its source is no longer marked: it is a waiting lead again
                            del self.targets[user]
                        self.rev += 1
                    if not go:
                        return
                    self._search(user, commands)
            else:
                with self.starts:
                    self._search(user, commands)
            self._follow()
        except Exception as error:
            print(f"scan: {error!r}", flush=True)
        finally:
            self._finished()

    def _finished(self):
        with self.lock:
            self.active -= 1
            self.rev += 1
        self.save()

    def _search(self, user, commands):
        """In contact-first mode only the quick pass runs. deepen() runs the rest where it can pay off."""
        if not self.optimize or "@" in user or user.startswith("+"):
            return self._run_tools(user, commands)
        first = {tool: cmd for tool, cmd in commands.items() if tool in QUICK_TOOLS}
        for tool, cmd in commands.items():
            if tool not in first and installed(cmd):
                self._state(user, tool, "later")
        leading = self._start_tools(user, first)
        while any(job.is_alive() for job in leading) and not self.stop_flag:
            for job in leading:  # wait a while, or until they are done
                job.join(8 / len(leading))
            if self._unread(user) >= 5:  # don't let good leads wait for the slowest tool
                self._read_pages(user)
                self._follow()
        self._run_tools(user, first, leading)

    def _held(self, user):
        """Tools that haven't had their turn: (those that can show contact details, those that can't)."""
        tools = [tool for tool, row in self.targets[user]["tools"].items()
                 if row["state"] in ("later", "skipped", "stopped")
                 and tool not in ("Page reader", "Profile reader", "Other spellings", "Web archive")]
        return [t for t in tools if t in CONTACT_TOOLS], [t for t in tools if t not in CONTACT_TOOLS]

    def _outlook(self, user):
        """Whether a deeper pass can lead to an email address or number, judged after the quick pass."""
        target = self.targets[user]
        if "@" in user or user.startswith("+") or target.get("queued") or \
                any(row["state"] in ("queued", "running") for row in target["tools"].values()):
            return None
        contact, rest = self._held(user)
        if not contact and not rest:
            return None
        row = {"contact": contact, "rest": rest, "good": False}
        found, places = set(), []
        for key, site in target["sites"].items():
            if self.marks.get(f"{user}|{key}") == "no" or not self._connected(user, key):
                continue
            found |= {kind for kind, _ in leads_from(site["details"], user)}
            found |= {kind for source, kind, _ in target["direct"] if source == key}
            if key in CONTACT_SITES:
                places.append(key)
        if "phone" in found:
            return {**row, "why": "a phone number was already found"}
        if "email" in found:
            return {**row, "good": bool(contact), "why": "an email address was found, a number may follow"}
        if places:
            return {**row, "good": bool(contact), "why": "it has accounts that often show contact details: " + ", ".join(places[:4])}
        return {**row, "why": "none of its accounts usually show contact details"}

    def deepen(self, users=None, everything=False):
        """The deeper pass: runs the tools the quick pass kept back, where asked for or where it looks worthwhile."""
        with self.lock:
            work = {}
            for user in list(self.targets) if users is None else users:
                look = self._outlook(user) if user in self.targets else None
                if not look or user in self._dropped() or (users is None and not everything and not look["good"]):
                    continue
                target = self.targets[user]
                commands = tool_commands(user, self.deep and not target.get("via"))
                names = look["contact"] + (look["rest"] if everything else [])
                work[user] = {t: commands[t] for t in names if t in commands and installed(commands[t])}
                if work[user]:
                    target["more_pages"] = target.get("more_pages", 0) + PAGES_DEEPER
                for tool in work[user]:
                    self._state(user, tool, "queued")
            work = {user: commands for user, commands in work.items() if commands}
            if not work:
                return False
            if not self.active:
                self.stop_flag = False
            self.active += len(work)

        def run(user, commands):
            try:
                with self.turn:
                    self._run_tools(user, commands)
                self._follow()
            except Exception as error:
                print(f"deeper: {error!r}", flush=True)
            finally:
                self._finished()

        for item in work.items():
            threading.Thread(target=run, args=item, daemon=True).start()
        return True

    # "queued" and "running" are only left over in a scan that isn't active when the launcher was closed
    RETRY, CONTINUE = ("failed", "noanswer"), ("partial", "stopped", "queued", "running")

    def _unfinished(self, states):
        """The tools in one of these states: {user: {tool: command}}. Empty while the scan is running."""
        if self.active:
            return {}
        work, gone = {}, self._dropped()
        for user, target in self.targets.items():
            if user in gone or target.get("queued"):
                continue
            names = [tool for tool, row in target["tools"].items() if row["state"] in states]
            commands = tool_commands(user, self.deep and not target.get("via")) if names else {}
            tools = {t: commands[t] for t in names if t in commands and installed(commands[t])}
            if tools or "Page reader" in names or "Profile reader" in names:
                work[user] = tools
        return work

    def again(self, states):
        """Runs those tools once more. What they found before stays. A tool that ran out of time gets twice as long."""
        with self.lock:
            work = self._unfinished(states)
            if not work:
                return False
            self.stop_flag = False
            self.active += len(work)
            for user, commands in work.items():
                target = self.targets[user]
                for tool in commands:
                    if target["tools"][tool]["state"] == "partial":
                        longer = target.setdefault("longer", {})
                        longer[tool] = longer.get(tool, 1) * 2
                    target.get("notes", {}).pop(tool, None)
                    self._state(user, tool, "queued")

        def run(user, commands):
            try:
                with self.turn:
                    self._run_tools(user, commands)
                self._follow()
            except Exception as error:
                print(f"again: {error!r}", flush=True)
            finally:
                self._finished()

        for item in work.items():
            threading.Thread(target=run, args=item, daemon=True).start()
        return True

    def _start_tools(self, user, commands):
        jobs = [threading.Thread(target=self._job, args=(user, tool, cmd), daemon=True)
                for tool, cmd in commands.items() if installed(cmd)]
        for job in jobs:
            job.start()
            time.sleep(0.05)  # keeps the queue in order
        return jobs

    def _run_tools(self, user, commands, jobs=None):
        for job in self._start_tools(user, commands) if jobs is None else jobs:
            job.join()
        # Runs after the real tools: together they flood the connection and miss results.
        email, phone = "@" in user, user.startswith("+")
        names = [] if phone else CONTROLLED_EMAIL if email else CONTROLLED  # phone_run.py has its own test
        controls = [threading.Thread(target=self._control, args=(tool, email), daemon=True)
                    for tool in names if tool in commands and installed(commands[tool])]
        for job in controls:
            job.start()
        for job in controls:
            job.join()
        if not email and not phone and not self.stop_flag:
            self._enrich(user)
            self._read_pages(user)

    def _state(self, user, tool, state, secs=0):
        with self.lock:
            self.targets[user]["tools"][tool] = {"state": state, "secs": round(secs)}
            self.rev += 1

    def _register(self, proc):
        with self.lock:
            self.procs.add(proc)
            if self.stop_flag:
                kill(proc)

    def _job(self, user, tool, cmd):
        if tool == "Telerecon" and not TELEGRAM.status()["connected"] or \
                tool == "Osintgram" and not INSTAGRAM_SESSION.exists():
            return self._state(user, tool, "setup")
        with slots(tool).take(1 if self.optimize and tool not in CONTACT_TOOLS else 0):
            if self.stop_flag or user.lower() in self.removed:
                return self._state(user, tool, "stopped")
            start = time.time()
            self._state(user, tool, "running")
            try:
                limit = time_limit(tool, self.deep and not self.targets[user].get("via")) * self.targets[user].get("longer", {}).get(tool, 1)
                state = run_tool(cmd, Parser(tool, user, self), limit, self._register, lambda: self.stop_flag)
            except Exception as error:  # one broken tool must not end the scan
                print(f"{tool}: {error!r}", flush=True)
                state = "failed"
            self._state(user, tool, state, time.time() - start)

    def _control(self, tool, email):
        name = control_name(tool, email)
        if not CONTROL.claim(name):
            return
        sites = None
        try:
            with slots(tool).take(2):
                if self.stop_flag:
                    return
                fake = random.choice("qzx") + "".join(random.choices(string.ascii_lowercase + string.digits, k=13))
                if email:
                    fake += "@gmail.com"
                sink = ControlSink()
                state = run_tool(tool_commands(fake, False)[tool], Parser(tool, fake, sink), 180,
                                 self._register, lambda: self.stop_flag)
                if state == "done" or (state != "stopped" and sink.sites):
                    sites = sink.sites
        except Exception as error:
            print(f"control {tool}: {error!r}", flush=True)
        finally:
            CONTROL.release(name, sites)
            with self.lock:
                self.rev += 1

    def _enrich(self, user):
        """Read public profile fields from well-supported pages that have none yet."""
        exe = shutil.which("socid_extractor")
        if not exe:
            return
        with self.lock:
            urls = [(k, s["url"]) for k, s in self.targets[user]["sites"].items() if not s.get("dark")
                    if not s["details"] and "asked" not in s and len(self._trusted(k, s)) >= 2][:30]
            for key, _ in urls:
                self.targets[user]["sites"][key]["asked"] = True
        start = time.time()
        self._state(user, "Profile reader", "running")

        def read(key, url):
            with LIGHT_SLOTS.take():
                if self.stop_flag:
                    return
                try:
                    out = subprocess.run([exe, "--url", url], capture_output=True, text=True,
                                         timeout=25, stdin=subprocess.DEVNULL).stdout
                except (subprocess.TimeoutExpired, OSError):
                    return
                for line in out.splitlines():
                    match = re.match(r"^(\w+): (.+)$", line)
                    if match:
                        self.add_detail(user, key, match[1], match[2])

        readers = [threading.Thread(target=read, args=item, daemon=True) for item in urls]
        for reader in readers:
            reader.start()
        for reader in readers:
            reader.join()
        self._state(user, "Profile reader", "stopped" if self.stop_flag else "done", time.time() - start)

    # following leads
    def _dropped(self):
        """Webs the user removed, and followed leads whose every source is gone or marked as not theirs."""
        gone = {user for user in self.targets if user.lower() in self.removed}
        while True:
            more = {user for user, t in self.targets.items() if user not in gone and t.get("via") and all(
                self.marks.get(ref) == "no" or ref.split("|")[0] in gone for ref in t["via"]["from"])}
            if not more:
                return gone
            gone |= more

    def remove(self, value, back=False):
        """Takes a web or lead off the graph. Nothing is deleted, so it can be put back."""
        value = value.lower()
        with self.lock:
            self.removed = [v for v in self.removed if v != value] + ([] if back else [value])
            self.rev += 1
        self.save()

    def _imported(self, user):
        """Whether a web started from an imported profile the user hasn't marked as theirs.

        Follower lists are other people. Their contact details aren't hunted for or looked up.
        """
        with self.lock:
            seen = set()
            while user in self.targets and user not in seen:
                seen.add(user)
                target = self.targets[user]
                if not target.get("via"):
                    return any(GIVEN in site["tools"] and self.marks.get(f"{user}|{key}") != "yes"
                               for key, site in target["sites"].items())
                user = target["via"]["from"][0].split("|")[0]
            return False

    def _fast(self, user):
        return self.optimize and not self._imported(user)

    def _mine(self, ref):
        """Whether an account counts as the user's: marked by hand, or everything when auto is on."""
        user, _, key = ref.partition("|")
        site = self.targets.get(user, {}).get("sites", {}).get(key)
        mark = self.marks.get(ref)
        if mark or not site:
            return mark == "yes"
        if site.get("dark"):  # a mention, not an account
            return False
        if self.targets[user].get("guessed"):  # in use, but maybe by someone else, so only what they mark counts
            return False
        return self.auto and self._level(user, key, site) != "unreliable" and not self._imported(user)

    def _may_follow(self, ref, value):
        """An imported profile is certain for its own web, so usernames on it are followed.

        Emails and numbers on it still wait until the user says the account is theirs.
        """
        if self._mine(ref):
            return True
        user, _, key = ref.partition("|")
        site = self.targets.get(user, {}).get("sites", {}).get(key)
        return bool(site) and GIVEN in site["tools"] and self.marks.get(ref) != "no" \
            and "@" not in value and not value.startswith("+")

    def _connected(self, user, key):
        """Whether an account's page is worth reading for leads.

        A username you typed may be used by you on any site. A username that was found because a
        profile links to one account says nothing about that name on other sites, so only the
        linked account itself counts.
        """
        target, ref = self.targets[user], f"{user}|{key}"
        if self._mine(ref):
            return True
        if self.marks.get(ref) == "no":
            return False
        site = target["sites"][key]
        if self._level(user, key, site) not in ("strong", "likely"):
            return False
        via = target.get("via")
        return not via or key in via["sites"] or "Page reader" in site["tools"]

    @staticmethod
    def _room(target):
        return PAGES_MOST + target.get("more_pages", 0) - target.get("pages", [0])[0]

    def _unread(self, user):
        with self.lock:
            target = self.targets[user]
            if self._room(target) <= 0:
                return 0
            return sum("read" not in site and self._connected(user, key) for key, site in target["sites"].items())

    def _read_pages(self, user, only=None):
        """Opens the connected profiles, and websites they link to, and notes what they point at."""
        if "@" in user or user.startswith("+") or self.stop_flag:
            return
        start = time.time()
        self._state(user, "Page reader", "running")
        fake = random.choice("qzx") + "".join(random.choices(string.ascii_lowercase + string.digits, k=11))
        websites = {}  # linked from the profiles; often named after their owner
        with self.lock:
            sites = self.targets[user]["sites"]
            pages = [(key, site["url"]) for key, site in sites.items()
                     if "read" not in site and self._connected(user, key) and (only is None or key == only)]
            pages = sorted(pages, key=lambda page: page[0] not in CONTACT_SITES)
            room = self._room(self.targets[user])
            pages = pages if only else pages[:max(0, room)]

        def read(item):
            if self.stop_flag:
                return False
            key, url = item
            found = page_links.read(url, handle_from, site_key, None if key in websites else user, fake,
                                    key in websites and self._fast(user))
            with self.lock:
                sites[key]["read"] = found is not None
            if not found:
                return False
            text = ""
            for link in found["accounts"]:
                if len(text) + len(link) < 590:  # details are cut at 600 characters
                    text += link + " "
            self.add_detail(user, key, "links_on_page", text.strip())
            self.add_detail(user, key, "email_on_page", " ".join(found["emails"]))
            self.add_detail(user, key, "phone", " ".join(found["phones"][:1]))
            return True

        with ThreadPoolExecutor(6) as pool:
            count = sum(pool.map(read, pages))
            total = len(pages)
            with self.lock:
                for key, site in sites.items():
                    if not self._connected(user, key) or only not in (None, key) or "Page reader" in site["tools"]:
                        continue
                    for kind, link in leads_from(site["details"], user):
                        home = site_key(link, user) if kind == "link" else key
                        if home != key and home not in sites and home not in websites and "." in home and (
                                home in LINK_PAGES or home.endswith(".carrd.co") or categorise(home) == "Forums & other"):
                            websites[home] = link
            for home, link in list(websites.items())[:5]:
                self.add_site("Page reader", user, home, link, "Linked websites")
            count += sum(pool.map(read, list(websites.items())[:5]))
            total += min(5, len(websites))
        if only is None or total:
            with self.lock:
                pages = self.targets[user].setdefault("pages", [0, 0])
                pages[:] = pages[0] + total, pages[1] + count
            self.add_note("Page reader", user, f"opened {pages[0]} pages, {pages[1]} could be read")
        self._state(user, "Page reader", "stopped" if self.stop_flag else "done", time.time() - start)

    def _candidates(self):
        """Usernames, emails and numbers not searched yet, best first. "mine" says if it may go on."""
        found, dropped = {}, self._dropped()
        for user, target in self.targets.items():
            hop = target.get("via", {}).get("hop", 0) + 1
            for key, site in target["sites"].items():
                if user in dropped or not self._connected(user, key):
                    continue
                ref = f"{user}|{key}"
                links = {(handle_from(link.rstrip(".,;)/")) or "").lower(): site_key(link, "")
                         for text in site["details"].values() for link in URL.findall(str(text))}
                leads = list(leads_from(site["details"], user)) + [(k, v) for s, k, v in target["direct"] if s == key]
                for kind, value in leads:
                    if kind == "username":
                        good = USERNAME.fullmatch(value) and len(value) > 2 and value.lower() not in NOT_HANDLES
                    elif kind in ("email", "phone"):
                        good = (ADDRESS if kind == "email" else PHONE).fullmatch(value) and not page_links.ROLE.match(value)
                    else:
                        good = False
                    if not good:
                        continue
                    row = found.setdefault(value.lower(), {"value": value, "kind": kind, "mine": False, "score": 0,
                                                           "via": {"from": [], "sites": [], "hop": hop}})
                    if ref in row["via"]["from"]:
                        continue
                    row["via"]["from"].append(ref)
                    row["via"]["hop"] = min(hop, row["via"]["hop"])
                    if links.get(value.lower()):
                        row["via"]["sites"].append(links[value.lower()])
                    row["mine"] = row["mine"] or self._may_follow(ref, value)
                    row["score"] += (10 if self.marks.get(ref) == "yes" else 0) + \
                        {"strong": 3, "likely": 2}.get(self._level(user, key, site), 1)
        known = {user.lower() for user in self.targets}
        rows = [row for value, row in found.items() if value not in known and value not in self.removed]
        numbers = {self._root(ref) for row in found.values() if row["kind"] == "phone"
                   for ref in row["via"]["from"] if self._mine(ref)}
        for row in rows:
            row["skip"] = None
            if row["kind"] == "username" and all(self._fast(ref.split("|")[0]) for ref in row["via"]["from"]):
                if any(self._root(ref) in numbers for ref in row["via"]["from"]):
                    row["skip"] = "a phone number was already found"
                elif not CONTACT_SITES & set(row["via"]["sites"]):
                    row["skip"] = "that site rarely shows contact details"
        return sorted(rows, key=lambda row: (not self.optimize or row["kind"] == "username", row["via"]["hop"], -row["score"]))

    # going even deeper, from the accounts the user marked
    def _further(self, user):
        """What the next round would try for this web, or None when no account on it is the user's."""
        target = self.targets[user]
        if "@" in user or user.startswith("+") or target.get("queued"):
            return None
        mine = [key for key in target["sites"] if self._mine(f"{user}|{key}")]
        if not mine:
            return None
        sites = {key: target["sites"][key] for key in mine}
        names = {str(v) for site in sites.values() for k, v in site["details"].items() if k.lower() in NAME_KEYS}
        known = {name.lower() for name in self.targets} | set(target.get("tried", ()))
        contact, rest = self._held(user)
        return {"mine": mine, "tools": contact + rest,
                "names": [name for name in spellings(user, sorted(names)) if name not in known][:SPELLINGS],
                "old": [key for key, site in sites.items() if "archived" not in site][:OLD_PAGES],
                "again": [key for key, site in sites.items() if not site.get("read") and site.get("tries", 0) < 2]}

    def even_deeper(self):
        with self.lock:
            if self.active:
                return False
            work = {user: plan for user in self.targets if user not in self._dropped()
                    for plan in [self._further(user)] if plan and any(plan[k] for k in ("tools", "names", "old", "again"))}
            if not work:
                return False
            self.stop_flag = False
            self.active += len(work)
            self.limit = max(self.limit, self._followed() + self._step())
            for user, plan in work.items():
                target = self.targets[user]
                target["more_pages"] = target.get("more_pages", 0) + PAGES_DEEPER
                target["tried"] = target.get("tried", []) + plan["names"]
                for key in plan["again"]:
                    target["sites"][key]["tries"] = target["sites"][key].get("tries", 0) + 1
                    target["sites"][key].pop("read", None)
                for tool in plan["tools"] + ["Other spellings"] * bool(plan["names"]) + ["Web archive"] * bool(plan["old"]):
                    self._state(user, tool, "queued")

        def run(user, plan):
            try:
                with self.turn:
                    jobs = [threading.Thread(target=part, args=(user, plan), daemon=True)
                            for part in (self._old_pages, self._spellings)]
                    for job in jobs:
                        job.start()
                    commands = tool_commands(user, self.deep and not self.targets[user].get("via"))
                    self._run_tools(user, {t: commands[t] for t in plan["tools"] if t in commands})
                    for job in jobs:
                        job.join()
                self._follow()
            except Exception as error:
                print(f"even deeper: {error!r}", flush=True)
            finally:
                self._finished()

        for item in work.items():
            threading.Thread(target=run, args=item, daemon=True).start()
        return True

    def _spellings(self, user, plan):
        if not plan["names"]:
            return
        clues = []
        with self.lock:
            for key in plan["mine"]:
                site = self.targets[user]["sites"][key]
                facts = {k.lower(): str(v) for k, v in site["details"].items()}
                clues.append({"site": key, "url": site["url"], "user": user,
                              "name": next((facts[k] for k in ("fullname", "full_name", "name", "display_name") if facts.get(k)), ""),
                              "image": next((facts[k] for k in ("image", "avatar", "avatar_url") if facts.get(k)), "")})
        self._job(user, "Other spellings", [venv("maigret", "python"), str(HERE / "spellings_run.py"), venv("maigret"),
                                            json.dumps({"names": plan["names"], "clues": clues[:15]})])

    def _old_pages(self, user, plan):
        """Reads older copies of the user's own profiles: people remove a number or link later on."""
        if not plan["old"]:
            return
        start, found, asked, silent = time.time(), 0, 0, 0
        self._state(user, "Web archive", "running")
        year = time.gmtime().tm_year
        for key in plan["old"]:  # one at a time: the archive blocks anyone who asks too fast
            site, seen = self.targets[user]["sites"][key], set()
            for when in ("20100101", f"{year - 3}0701"):
                if self.stop_flag or time.time() - start > 200:
                    break
                copy = page_links.archived(site["url"], when)
                time.sleep(1)
                if copy is None:
                    silent += 1
                    break  # tried again in the next round
                if not copy:  # no copy from any year
                    site["archived"] = True
                    break
                if copy[0] in seen:
                    continue
                seen.add(copy[0])
                asked += 1
                old = page_links.read(site["url"], handle_from, site_key, user, None, old=copy[1])
                if old:
                    found += 1
                    self.add_detail(user, key, "old_links_on_page", " ".join(old["accounts"])[:590])
                    self.add_detail(user, key, "old_email_on_page", " ".join(old["emails"]))
                    self.add_detail(user, key, "old_phone", " ".join(old["phones"][:1]))
            else:
                site["archived"] = True
        self.add_note("Web archive", user, f"found {asked} older copies of {len(plan['old'])} pages, {found} could be read" +
                      (f". The archive didn't answer for {silent}" if silent else ""))
        self._state(user, "Web archive", "stopped" if self.stop_flag else "done", time.time() - start)

    def answer_maybe(self, user, name, mine):
        """The user says whether an account under another spelling is theirs."""
        with self.lock:
            row = self.targets.get(user, {}).get("maybe", {}).get(name)
            refs = [f"{user}|{key}" for key in self.targets.get(user, {}).get("sites", {}) if self._mine(f"{user}|{key}")]
            if not row:
                return False
            row["no"] = not mine
            self.rev += 1
            if mine and refs:
                if not self.active:
                    self.stop_flag = False
                keys = [account["site"] for account in row["accounts"]]
                for key in keys:
                    self.marks[f"{name}|{key}"] = "yes"
                self.add_target(name, {"from": refs[:3], "sites": keys, "hop": self.targets[user].get("via", {}).get("hop", 0) + 1})
                for account in row["accounts"]:
                    self.add_site("Other spellings", name, account["site"], account["url"], None)
        self.save()
        return True

    def _root(self, ref):
        """The starting point a lead goes back to."""
        user, seen = ref.split("|")[0], set()
        while user not in seen and self.targets.get(user, {}).get("via"):
            seen.add(user)
            user = self.targets[user]["via"]["from"][0].split("|")[0]
        return user

    def _step(self):
        return FOLLOW_STEP_DEEP if self.deep else FOLLOW_STEP

    def _followed(self):
        return sum("via" in target for target in self.targets.values())

    def _follow(self):
        """Searches on from the user's own accounts. Leads from other accounts wait for the user."""
        with self.lock:
            if self.stop_flag:
                return
            self.limit = self.limit or self._step()
            ready = [row for row in self._candidates() if row["mine"] and not row["skip"]]
            room = max(0, self.limit - self._followed())
            for row in ready[:room]:
                self.add_target(row["value"], row["via"])
            self.capped = len(ready) > room

    def go_on(self, ref=None, more=False):
        """Continues after the user marked an account, turned auto on, or asked for more."""
        user, _, key = (ref or "").partition("|")
        with self.lock:
            if ref and key not in self.targets.get(user, {}).get("sites", {}):
                return
            if ref or more:
                self.limit = max(self.limit, self._followed() + self._step())
            if not self.active:
                self.stop_flag = False
            self.active += 1
            self.rev += 1
            users = [user] if ref else [u for u, t in self.targets.items() if not t.get("queued")]

        def run():
            try:
                for name in users:
                    self._read_pages(name, key or None)
                self._follow()
            except Exception as error:
                print(f"follow: {error!r}", flush=True)
            finally:
                self._finished()

        threading.Thread(target=run, daemon=True).start()

    def stop(self):
        with self.lock:
            self.stop_flag = True
            for proc in self.procs:
                if proc.poll() is None:
                    kill(proc)

    # output
    @staticmethod
    def _trusted(key, site, email=False):
        return [t for t in site["tools"]
                if t not in site.get("false", ()) and not CONTROL.bad(control_name(t, email), key)]

    def _level(self, user, key, site):
        trusted = self._trusted(key, site, "@" in user)
        facts = [v for v in site["details"].values()
                 if str(v).lower() not in EMPTY | {"0", "true"} and v.lower() != user.lower()]
        if not trusted:
            return "unreliable"
        if len(trusted) >= 3 or len(facts) >= 3 or GIVEN in trusted:
            return "strong"
        if len(trusted) == 2 or facts or "@" in user or user.startswith("+") or "Page reader" in trusted:
            return "likely"
        return "weak"

    def snapshot(self):
        with self.lock:
            targets, leads = [], {}

            def lead(kind, value, ref):
                entry = leads.setdefault((kind, value.lower()), {"kind": kind, "value": value, "from": []})
                if ref not in entry["from"]:
                    entry["from"].append(ref)

            dropped = self._dropped()
            for user, target in self.targets.items():
                if user in dropped or target.get("queued"):
                    continue
                sites = []
                for key, site in target["sites"].items():
                    ref = f"{user}|{key}"
                    level = self._level(user, key, site)
                    mark = self.marks.get(ref)
                    sites.append({"ref": ref, "site": key, "url": site["url"], "tools": site["tools"],
                                  "details": site["details"], "level": level, "mark": mark,
                                  "dark": bool(site.get("dark")),
                                  "category": "Dark web" if site.get("dark") else categorise(key, site["hint"])})
                    if level != "unreliable" and mark != "no":
                        for kind, value in leads_from(site["details"], user):
                            if kind != "link" or site_key(value, user) != key:
                                lead(kind, value, ref)
                        for source, kind, value in target["direct"]:
                            if source == key:
                                lead(kind, value, ref)
                breaches = [{"source": source, "subjects": b["subjects"], "note": b["note"],
                             "tools": b.get("tools", ["GoSearch"]),
                             "exposed": sorted({f.strip() for s in b["subjects"]
                                                for f in target["exposed"].get(s, "").split(",") if f.strip()})}
                            for source, b in target["breaches"].items()]
                # The lookup says which data types leaked, never the values themselves.
                leaked = [subject for subject, fields in target["exposed"].items()
                          if re.search(r"phone|mobile", fields, re.I)]
                if leaked:
                    breaches.append({"source": "Phone number leaked", "subjects": leaked, "exposed": [], "tools": [],
                                     "note": "At least one breach listed for " + ", ".join(leaked) +
                                             " included a phone number. The number itself isn't shown."})
                targets.append({"user": user, "sites": sites, "breaches": breaches, "tools": target["tools"],
                                "notes": target.get("notes", {}), "about": target.get("about"),
                                "via": target.get("via"), "deeper": self._outlook(user),
                                "further": self._further(user),
                                "maybe": [{"name": name, "accounts": row["accounts"]} for name, row in target.get("maybe", {}).items()
                                          if not row["no"] and name.lower() not in self.removed and name.lower() not in {u.lower() for u in self.targets}]})
            found = [l for l in leads.values() if (l["kind"] != "avatar" or len(l["from"]) > 1) and
                     l["value"].lower() not in self.removed]
            rows = [{"value": row["value"], "kind": row["kind"], "from": row["via"]["from"], "mine": row["mine"],
                     "skip": row["skip"]} for row in self._candidates()]
            return {"id": self.id, "rev": self.rev, "created": self.created, "deep": self.deep, "auto": self.auto, "optimize": self.optimize, "capped": self.capped,
                    "again": {name: sum(max(1, len(tools)) for tools in self._unfinished(states).values())
                              for name, states in (("retry", self.RETRY), ("continue", self.CONTINUE))},
                    "numbers": {ref[7:]: mark for ref, mark in self.marks.items() if ref.startswith("number|") and mark},
                    "removed": self.removed, "queue": [u for u, t in self.targets.items() if t.get("queued")],
                    "waiting": [row for row in rows if not row["mine"]],
                    "skipped": [row for row in rows if row["mine"] and row["skip"]],
                    "running": self.active > 0, "guessing": self.guessing, "checking": sorted(CONTROL.busy),
                    "targets": targets, "leads": found}

    def save(self):
        with self.lock:
            SCANS.mkdir(parents=True, exist_ok=True)
            data = {k: getattr(self, k) for k in ("id", "created", "deep", "auto", "optimize", "limit", "targets", "marks", "removed")}
            path = SCANS / f"{self.id}.json"
            path.write_text(json.dumps(data))
            path.chmod(0o600)


class AccountLogin:
    """One login at a time. What the user types goes to the login script and isn't kept here."""

    def __init__(self, python, script, files):
        self.command, self.files = [venv(python, "python"), str(HERE / script)], files
        self.lock = threading.Lock()
        self.proc = None
        self.state, self.message = "idle", ""

    def status(self):
        with self.lock:
            return {"connected": all(f.exists() for f in self.files), "state": self.state, "message": self.message}

    def start(self, login):
        self.cancel()
        proc = subprocess.Popen(self.command + ["--web"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True, start_new_session=True)
        with self.lock:
            self.proc, self.state, self.message = proc, "working", ""
        threading.Thread(target=self._follow, args=(proc,), daemon=True).start()
        self._write(proc, login)

    @staticmethod
    def _write(proc, row):
        try:
            proc.stdin.write(json.dumps(row) + "\n")
            proc.stdin.flush()
        except OSError:
            pass  # it already ended, and _follow reports that

    def _follow(self, proc):
        timer = threading.Timer(600, kill, (proc,))
        timer.start()
        for line in proc.stdout:
            try:
                row = json.loads(line)
                state, message = row["state"], row["message"]
            except (ValueError, KeyError, TypeError):
                continue
            with self.lock:
                if self.proc is proc:
                    self.state, self.message = state, message
        proc.wait()
        timer.cancel()
        with self.lock:
            if self.proc is proc and self.state in ("working", "code", "choose", "password"):
                self.state, self.message = "failed", "The login stopped before it finished. Try again."

    def code(self, code):
        with self.lock:
            if self.state not in ("code", "choose", "password"):
                return
            self.state, self.message = "working", ""
            proc = self.proc
        self._write(proc, {"code": code})

    def cancel(self):
        with self.lock:
            proc, self.proc, self.state, self.message = self.proc, None, "idle", ""
        if proc and proc.poll() is None:
            kill(proc)

    def logout(self):
        self.cancel()
        if self is TELEGRAM and self.status()["connected"]:
            try:
                subprocess.run(self.command + ["--logout"], timeout=20, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except (subprocess.TimeoutExpired, OSError):
                pass
        for file in self.files:
            file.unlink(missing_ok=True)


class Limits:
    """The limits that can be changed on the page. Kept in settings.json, used from the next tool or page on."""

    FILE = HOME / "settings.json"
    ROWS = {
        "HEAVY_SLOTS": ("Big tools at once", 1, 12),
        "LIGHT_SLOTS": ("Small tools at once", 1, 32),
        "LEADS_AT_ONCE": ("Followed leads at once", 1, 24),
        "STARTS_AT_ONCE": ("Profiles at once", 1, 50),
        "PAGES_MOST": ("Pages opened per web", 5, 250),
        "PAGES_DEEPER": ("Extra pages per deeper pass", 5, 150),
        "MINUTES": ("Minutes per tool", 1, 60),
        "MINUTES_DEEP": ("Minutes per tool, deep scan (Maigret and Social Analyzer)", 1, 300),
        "FOLLOW_STEP": ("Followed leads before it asks", 5, 500),
        "FOLLOW_STEP_DEEP": ("Followed leads before it asks, deep scan", 5, 1000),
    }

    def __init__(self):
        self.lock = threading.Lock()
        self.defaults = {name: self.value(name) for name in self.ROWS}

    @staticmethod
    def value(name):
        now = globals()[name]
        return now.count if isinstance(now, Slots) else now

    def status(self):
        return {"limits": [{"name": name, "text": text, "min": low, "max": high, "value": self.value(name),
                            "default": self.defaults[name]} for name, (text, low, high) in self.ROWS.items()]}

    def check(self, values):
        if not isinstance(values, dict) or not values or set(values) - set(self.ROWS):
            raise ValueError("Those settings aren't known.")
        for name, value in values.items():
            text, low, high = self.ROWS[name]
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"{text}: use a whole number from {low} to {high}.")

    def apply(self, values):
        for name, value in values.items():
            if isinstance(globals()[name], Slots):
                globals()[name].resize(value)
            else:
                globals()[name] = value
        for scan in list(LIVE.values()):  # a running scan keeps the numbers it started with
            with scan.lock:
                if not scan.active:
                    scan.turn, scan.starts = threading.Semaphore(LEADS_AT_ONCE), threading.Semaphore(STARTS_AT_ONCE)

    def save(self, values):
        self.check(values)
        with self.lock:
            temp = self.FILE.with_suffix(".tmp")
            temp.write_text(json.dumps({**{name: self.value(name) for name in self.ROWS}, **values}))
            os.replace(temp, self.FILE)
            self.apply(values)

    def load(self):
        try:
            raw = json.loads(self.FILE.read_text())
        except FileNotFoundError:
            return
        except (OSError, ValueError) as error:
            print(f"settings.json was skipped: {error}", flush=True)
            return
        if not isinstance(raw, dict): return
        vals = {k: raw[k] for k, (_, lo, hi) in self.ROWS.items() if type(raw.get(k)) is int and lo <= raw[k] <= hi}
        if vals: self.apply(vals)


class BusterKeys:
    """Stores Buster's API keys without exposing them through status responses."""

    def __init__(self):
        self.path = HOME / "src" / "buster" / "data" / "api-keys.yaml"
        self.lock = threading.Lock()

    def status(self):
        with self.lock:
            return {"configured": self.path.is_file()}

    def save(self, keys):
        if not isinstance(keys, dict) or not keys or any(
                not isinstance(name, str) or not name or not isinstance(value, str) or not value.strip()
                for name, value in keys.items()):
            raise ValueError("Provide at least one API key name and non-empty string value.")
        lines = ["apikeys:"]
        for name, value in keys.items():
            lines.extend((f"  {json.dumps(name)}:", f"    key: {json.dumps(value)}"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = None
        with self.lock:
            try:
                with tempfile.NamedTemporaryFile(
                        mode="w", encoding="utf-8", dir=self.path.parent,
                        prefix=".api-keys-", suffix=".tmp", delete=False) as temp:
                    temp_path = Path(temp.name)
                    temp.write("\n".join(lines) + "\n")
                    temp.flush()
                    os.fsync(temp.fileno())
                temp_path.chmod(0o600)
                os.replace(temp_path, self.path)
            finally:
                if temp_path is not None:
                    temp_path.unlink(missing_ok=True)

    def clear(self):
        with self.lock:
            self.path.unlink(missing_ok=True)


INSTAGRAM = AccountLogin("osintgram", "instagram_login.py", [INSTAGRAM_SESSION])
TELEGRAM = AccountLogin("telerecon", "telegram_login.py", TELEGRAM_FILES)
ACCOUNTS = {"instagram": INSTAGRAM, "telegram": TELEGRAM}
BUSTER_KEYS = BusterKeys()
LIMITS = Limits()
DARK = darkweb.DarkWeb(HOME, venv("leakrecon", "python"))
LIVE = {}
LIVE_LOCK = threading.Lock()


def get_scan(scan_id):
    if not re.fullmatch(r"[\w-]{1,40}", scan_id or ""):
        return None
    with LIVE_LOCK:
        if scan_id not in LIVE:
            try:
                LIVE[scan_id] = Scan(json.loads((SCANS / f"{scan_id}.json").read_text()))
            except (OSError, ValueError):
                return None
        return LIVE[scan_id]


def list_scans():
    rows = {}
    for path in SCANS.glob("*.json"):
        try:
            data = json.loads(path.read_text())
            rows[data["id"]] = {"id": data["id"], "created": data["created"], "users": [u for u, t in data["targets"].items() if not t.get("via")]}
        except (OSError, ValueError, KeyError):
            continue
    for scan in list(LIVE.values()):
        if not scan.targets:  # started for guesses, and none are in use so far
            rows.pop(scan.id, None)
            continue
        rows[scan.id] = {"id": scan.id, "created": scan.created, "users": [u for u, t in list(scan.targets.items()) if not t.get("via")]}
    return sorted(rows.values(), key=lambda r: -r["created"])


def mention_finds(hit):
    """Full numbers and other email addresses in the text of a hit."""
    text = hit["title"] + " . " + hit["text"]
    rows = [("phone", number) for number in phones_from("text", text)] + [("email", mail.lower()) for mail in EMAIL.findall(text)]
    return [[kind, value] for kind, value in dict.fromkeys(rows) if value != hit["target"].lower()][:10]


def marked_clues(scan_id=None):
    """What the accounts marked This is mine say, in one scan or in all of them."""
    rows = []
    for name in [scan_id] if scan_id else [path.stem for path in SCANS.glob("*.json")] + list(LIVE):
        scan = LIVE.get(name) or (get_scan(name) if scan_id else None)
        try:
            if scan:
                with scan.lock:
                    data = json.loads(json.dumps({"targets": scan.targets, "marks": scan.marks, "removed": scan.removed}))
            else:
                data = json.loads((SCANS / f"{name}.json").read_text())
        except (OSError, ValueError):
            continue
        rows.append(data)
    return email_guess.clues(rows, leads_from)


# ---------------------------------------------------------------- web server


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def allowed(self):
        """Blocks other websites (and DNS rebinding) from driving the launcher."""
        hosts = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
        origin = self.headers.get("Origin")
        return self.headers.get("Host") in hosts and (not origin or urlparse(origin).netloc in hosts)

    def send(self, body, status=200, kind="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.allowed():
            return self.send({"error": "Blocked"}, 403)
        path, _, query = self.path.partition("?")
        if path == "/":
            return self.send((HERE / "index.html").read_bytes(), kind="text/html")
        if path == "/api/scans":
            return self.send(list_scans())
        if path in ("/api/instagram", "/api/telegram"):
            return self.send(ACCOUNTS[path[5:]].status())
        if path == "/api/limits":
            return self.send(LIMITS.status())
        if path == "/api/buster":
            return self.send(BUSTER_KEYS.status())
        if path == "/api/darkweb":
            row = DARK.status()
            for hit in row["search"]["hits"]:
                hit["finds"] = mention_finds(hit)
            return self.send(row)
        if path == "/api/clues":
            return self.send(marked_clues())
        if path.startswith("/api/clues/"):
            scan = get_scan(path.rsplit("/", 1)[1])
            return self.send(marked_clues(scan.id)) if scan else self.send({"error": "That scan no longer exists."}, 404)
        if path.startswith("/api/scan/"):
            scan = get_scan(path.rsplit("/", 1)[1])
            if not scan:
                return self.send({"error": "That scan no longer exists."}, 404)
            if query == f"rev={scan.rev}":
                return self.send({"same": True})
            return self.send(scan.snapshot())
        self.send({"error": "Not found"}, 404)

    @staticmethod
    def login_row(name, data):
        """The checked login to pass on, or a message saying what is wrong with it."""
        text = {k: str(v).strip() for k, v in data.items()}
        if name == "telegram":
            phone = re.sub(r"[\s().-]", "", text.get("phone", ""))
            if not re.fullmatch(r"\d{1,12}", text.get("api_id", "")):
                return "The API ID is a number. Copy it from my.telegram.org."
            if not re.fullmatch(r"[0-9a-fA-F]{32}", text.get("api_hash", "")):
                return "The API hash has 32 characters. Copy it from my.telegram.org."
            if not PHONE.fullmatch(phone):
                return "Start the phone number with + and the country code."
            return {"api_id": text["api_id"], "api_hash": text["api_hash"], "phone": phone}
        if text.get("sessionid"):
            if not re.fullmatch(r'"?\d+(:|%3A)\S{20,}', text["sessionid"], re.I):
                return "That doesn't look like a sessionid cookie."
            return {"sessionid": text["sessionid"]}
        user, password = text.get("username", "").lstrip("@"), str(data.get("password", ""))
        if not re.fullmatch(r"[\w.]{1,30}", user) or not password:
            return "Fill in the Instagram username and password."
        return {"username": user, "password": password}

    def account(self, name, action, data):
        login = ACCOUNTS[name]
        if action == "login":
            row = self.login_row(name, data)
            if isinstance(row, str):
                return self.send({"error": row}, 400)
            login.start(row)
        elif action == "code":
            code = str(data.get("code", ""))[:200]
            if not code.strip():
                return self.send({"error": "Fill in the box first."}, 400)
            login.code(code)
        elif action == "cancel":
            login.cancel()
        elif action == "logout":
            login.logout()
        else:
            return self.send({"error": "Not found"}, 404)
        self.send(login.status())

    def dark(self, action, data):
        try:
            if action == "connect":
                DARK.connect()
            elif action == "disconnect":
                DARK.disconnect()
            elif action == "stop":
                DARK.stop()
            elif action == "search":
                scan = get_scan(data["id"]) if data.get("id") else None
                if data.get("id") and not scan:
                    return self.send({"error": "That scan no longer exists."}, 404)
                own = marked_clues(scan.id if scan else None)
                picked = [(str(kind), str(value)) for kind, value in data.get("targets") or []]
                if not all(kind in ("emails", "usernames", "names", "phones") and
                           any(row["value"] == value for row in own[kind]) for kind, value in picked):
                    raise ValueError("You can only search for what is marked as yours.")
                DARK.start(list(dict.fromkeys(picked)), [str(kind) for kind in data.get("kinds") or []])
            elif action == "add":
                return self.add_hit(data)
            else:
                return self.send({"error": "Not found"}, 404)
        except ValueError as error:
            return self.send({"error": str(error)}, 400)
        except OSError:
            return self.send({"error": "Tor or LeakRecon couldn't be started."}, 500)
        self.send({"ok": True})

    def add_hit(self, data):
        with DARK.lock:
            hits, number = DARK.search["hits"], data.get("hit")
            hit = hits[number] if type(number) is int and 0 <= number < len(hits) else None
        if not hit or hit["url"] != data.get("url"):  # a new search replaced the results
            raise ValueError("That result is gone. Search again.")
        extra = data.get("extra")
        if extra is not None and extra not in mention_finds(hit):
            raise ValueError("That isn't in this result.")
        scan = get_scan(data["id"]) if data.get("id") else Scan()
        if not scan:
            return self.send({"error": "That scan no longer exists."}, 404)
        own = marked_clues()[hit["kind"]]
        if data.get("id"):
            own = marked_clues(scan.id)[hit["kind"]] + own
        web = next((row["web"] for row in own if row["value"].lower() == hit["target"].lower()), "")
        scan.add_mention(web, hit, extra)
        with LIVE_LOCK:
            LIVE.setdefault(scan.id, scan)
        with DARK.lock:
            hit["added"] = hit["added"] + [[scan.id, extra[1] if extra else ""]]
        self.send({"id": scan.id})

    def do_POST(self):
        if not self.allowed() or self.headers.get("Content-Type") != "application/json":
            return self.send({"error": "Blocked"}, 403)
        try:
            data = json.loads(self.rfile.read(max(0, int(self.headers.get("Content-Length", 0)))))
            if self.path == "/api/limits":
                try:
                    LIMITS.save(data.get("limits"))
                except ValueError as error:
                    return self.send({"error": str(error)}, 400)
                except OSError:
                    return self.send({"error": "Could not save the settings."}, 500)
                return self.send(LIMITS.status())
            if self.path == "/api/buster/save":
                try:
                    BUSTER_KEYS.save(data.get("keys"))
                except ValueError as error:
                    return self.send({"error": str(error)}, 400)
                except OSError:
                    return self.send({"error": "Could not save Buster API keys."}, 500)
                return self.send(BUSTER_KEYS.status())
            if self.path == "/api/buster/clear":
                try:
                    BUSTER_KEYS.clear()
                except OSError:
                    return self.send({"error": "Could not clear Buster API keys."}, 500)
                return self.send(BUSTER_KEYS.status())
            if self.path.startswith("/api/darkweb/"):
                return self.dark(self.path.rsplit("/", 1)[1], data)
            if self.path == "/api/guess":
                python = venv("emailguesser", "python")
                if not EMAIL_GUESSER.is_file() or not installed([python]):
                    return self.send({"error": "emailGuesser isn't installed. The README says how to add it."}, 503)
                try:
                    return self.send({"emails": email_guess.guess(python, EMAIL_GUESSER, data)})
                except ValueError as error:
                    return self.send({"error": str(error)}, 400)
                except OSError:
                    return self.send({"error": "emailGuesser didn't give any guesses."}, 500)
            if self.path == "/api/check":
                emails = data.get("emails")
                if not isinstance(emails, list) or not 1 <= len(emails) <= email_guess.CHECKS_MOST or \
                        not all(isinstance(email, str) and ADDRESS.fullmatch(email) for email in emails):
                    return self.send({"error": f"Check 1 to {email_guess.CHECKS_MOST} addresses at a time."}, 400)
                scan = get_scan(data["id"]) if data.get("id") else Scan()
                if not scan:
                    return self.send({"error": "That scan no longer exists."}, 404)
                if not data.get("id"):
                    scan.deep, scan.auto, scan.optimize = bool(data.get("deep")), bool(data.get("auto")), bool(data.get("optimize", True))
                    with LIVE_LOCK:
                        LIVE[scan.id] = scan
                if not scan.check_guesses(list(dict.fromkeys(email.lower() for email in emails))):
                    return self.send({"error": "Guesses are already being checked in this scan."}, 409)
                return self.send({"id": scan.id})
            action = self.path.rsplit("/", 1)[1]
            account = re.fullmatch(r"/api/(instagram|telegram)/\w+", self.path)
            if account:
                return self.account(account[1], action, data)
            if action == "start":
                user = str(data.get("username", "")).strip().lstrip("@")
                email = str(data.get("email", "")).strip()
                phone = re.sub(r"[\s().-]", "", str(data.get("phone", "")).replace("(0)", ""))
                phone = re.sub(r"^00", "+", phone)
                if phone and not PHONE.fullmatch(phone):
                    return self.send({"error": "Start the phone number with + and the country code, "
                                               "for example +31 6 12345678."}, 400)
                accounts = []
                for row in (data.get("instagram") or [])[:IMPORT_MAX + 1]:
                    handle = str(row.get("handle", ""))
                    if not re.fullmatch(r"\w[\w.]{0,29}", handle, re.A):
                        return self.send({"error": "That isn't an Instagram username."}, 400)
                    accounts.append((handle, " ".join(str(row.get("name") or "").split())[:59]))
                if len(accounts) > IMPORT_MAX:
                    return self.send({"error": f"Pick {IMPORT_MAX} profiles at most."}, 400)
                if (user or not (email or phone or accounts)) and not USERNAME.fullmatch(user):
                    return self.send({"error": "Usernames can use letters, numbers, dots, dashes and "
                                               "underscores (40 max)."}, 400)
                if email and not ADDRESS.fullmatch(email):
                    return self.send({"error": "That email address doesn't look right."}, 400)
                scan = get_scan(data["id"]) if data.get("id") else None
                if scan is None:
                    scan = Scan()
                    scan.deep = bool(data.get("deep"))
                    scan.auto = bool(data.get("auto"))
                    scan.optimize = bool(data.get("optimize", True))
                    with LIVE_LOCK:
                        LIVE[scan.id] = scan
                for target in filter(None, (user, email, phone)):
                    scan.add_target(target)
                for handle, name in accounts:
                    scan.add_instagram(handle, name)
                return self.send({"id": scan.id})
            scan = get_scan(data.get("id"))
            if not scan:
                return self.send({"error": "That scan no longer exists."}, 404)
            if action == "stop":
                scan.stop()
            elif action == "mark" and data.get("mark") in ("yes", "no", None):
                with scan.lock:
                    scan.marks[str(data["ref"])[:200]] = data["mark"]
                    scan.rev += 1
                scan.save()
                if data["mark"] == "yes":
                    scan.go_on(str(data["ref"])[:200])
            elif action == "auto":
                with scan.lock:
                    scan.auto = bool(data.get("auto"))
                    scan.capped = False
                    scan.rev += 1
                scan.save()
                if scan.auto:
                    scan.go_on()
            elif action == "optimize":
                with scan.lock:
                    scan.optimize = bool(data.get("optimize"))
                    scan.rev += 1
                scan.save()
                if not scan.optimize:
                    scan.deepen(everything=True)
                scan.go_on()
            elif action == "deeper":
                users = data.get("users")
                if not scan.deepen([str(u) for u in users] if isinstance(users, list) else None, bool(data.get("everything"))):
                    return self.send({"error": "There is nothing left to search deeper there."}, 400)
            elif action == "remove" and str(data.get("value", "")).strip():
                scan.remove(str(data["value"]), data.get("back") is True)
            elif action in ("retry", "continue"):
                if not scan.again(scan.RETRY if action == "retry" else scan.CONTINUE):
                    return self.send({"error": "There is nothing to run again right now."}, 400)
            elif action == "further":
                if not scan.even_deeper():
                    return self.send({"error": "There is nothing new to try yet. Mark more accounts as yours first."}, 400)
            elif action == "maybe":
                if not scan.answer_maybe(str(data.get("user")), str(data.get("name")), data.get("mine") is True):
                    return self.send({"error": "That suggestion no longer exists."}, 404)
            elif action == "more":
                scan.go_on(more=True)
            elif action == "delete":
                scan.stop()
                if scan.active:
                    return self.send({"error": "The scan is still stopping. Try again in a moment."}, 409)
                with LIVE_LOCK:
                    LIVE.pop(scan.id, None)
                (SCANS / f"{scan.id}.json").unlink(missing_ok=True)
            else:
                return self.send({"error": "Not found"}, 404)
            self.send({"ok": True})
        except (ValueError, KeyError, TypeError, AttributeError):
            self.send({"error": "Bad request"}, 400)


def main():
    global CONTROL
    SCANS.mkdir(parents=True, exist_ok=True)
    CONTROL = Control()
    LIMITS.load()
    try:
        server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    except OSError:
        print(f"OSINT Web is already running: http://localhost:{PORT}")
        return
    server.daemon_threads = True

    def leave(*_):  # closing the window must also stop the tools
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, leave)
    signal.signal(signal.SIGHUP, leave)
    print(f"OSINT Web is running: http://localhost:{PORT}\nKeep this window open. Press Ctrl+C to quit.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        DARK.disconnect()
        for login in ACCOUNTS.values():
            login.cancel()
        for scan in LIVE.values():
            if scan.active:
                scan.stop()
                scan.save()


if __name__ == "__main__":
    main()
