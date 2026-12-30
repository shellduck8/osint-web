"""Opens a public page and lists the contact details and accounts its owner put on it.

Websites link to their own social accounts too. Those are recognised because they also appear on
the site's home page and on the page of a made-up user, and are left out.
"""
import ipaddress
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

for folder in (Path.home() / "osint-launcher" / "venvs" / "phone").glob("lib/python*/site-packages"):
    sys.path.append(str(folder))  # phonenumbers is installed there
try:
    import phonenumbers
except ImportError:
    phonenumbers = None

AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"
LARGEST = 2_000_000
SLOWEST = 20  # seconds for one page. Some sites send a page a few bytes at a time, without end.
CONTACT = re.compile(r"/(contact|kontakt|about|over-?(mij|ons)|impressum|imprint)[^/]*/?$", re.I)
HIDDEN = ("script", "style", "noscript", "template", "svg", "textarea")
MANY = 6  # a page linking to more accounts than this is showing other people, not its owner
ROLE = re.compile(r"^(no-?reply|support|help|info|contact|admin|abuse|privacy|legal|press|sales|security|hello|team|"
                  r"webmaster|postmaster|feedback|billing|example|user|name|you|your|email)([+.-].*)?@", re.I)
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,12}")
HOME_COUNTRY = "NL"  # for numbers like 06 12345678 on pages that don't show their country
COUNTRIES = {"uk": "GB", "com": None, "org": None, "net": None, "io": None, "me": None, "co": None, "tv": None,
             "ai": None, "app": None, "dev": None, "to": None, "gg": None, "im": None, "cc": None, "fm": None, "ly": None}
WRITTEN = re.compile(r"(?<![\w.+-])([\w.+-]{1,64})(?:@|\s*(?:\[at\]|\(at\)|\{at\})\s*)"
                     r"([\w-]+(?:(?:\.|\s*(?:\[dot\]|\(dot\)|\{dot\})\s*)[\w-]+)+)", re.I)
NUMBER = re.compile(r"(?<![\w+/.,:=-])(?:\+|00|\(?0)[\d](?:[\s().-]{0,3}\d){7,14}(?![\w/])")
DATE = re.compile(r"\d{1,2}[-./ ]\d{1,2}[-./ ]\d{4}")
FILES = re.compile(r"\.(png|jpe?g|gif|svg|webp|js|css|ico)$", re.I)


def public(url):
    """Pages can link anywhere, so addresses inside the home network are never opened."""
    parts = urllib.parse.urlsplit(url)
    try:
        if parts.scheme not in ("http", "https") or parts.port not in (None, 80, 443) or not parts.hostname:
            return False
        found = socket.getaddrinfo(parts.hostname, None)
        return bool(found) and all(ipaddress.ip_address(row[4][0].split("%")[0]).is_global for row in found)
    except (OSError, ValueError):
        return False


class Careful(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not public(newurl):
            raise urllib.error.URLError("blocked")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, any_status=False):
    """The page's HTML, or None. any_status also accepts a "not found" page."""
    try:
        if not public(url):
            return None
        request = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": "text/html",
                                                       "Accept-Language": "en"})
        try:
            reply = urllib.request.build_opener(Careful).open(request, timeout=12)
        except urllib.error.HTTPError as error:
            if not any_status or error.code not in (404, 410):
                return None
            reply = error
        with reply:
            if "html" not in (reply.headers.get("Content-Type") or ""):
                return None
            data, start = b"", time.monotonic()
            while len(data) < LARGEST and time.monotonic() - start < SLOWEST:
                part = reply.read1(65536)
                if not part:
                    break
                data += part
            return data.decode("utf-8", "replace")
    except Exception:  # broken sites fail in many ways, and none of them should stop a scan
        return None


class Links(HTMLParser):
    def __init__(self, base):
        super().__init__(convert_charrefs=True)
        self.base, self.links, self.own, self.data = base, set(), set(), None
        self.text, self.hidden, self.lang = [], 0, ""

    def add(self, href, own=False):
        try:
            href = urllib.parse.urljoin(self.base, href.strip())
            for name, inner in urllib.parse.parse_qsl(urllib.parse.urlsplit(href).query):
                if name in ("url", "u", "q", "to", "target") and re.match(r"https?://", inner):
                    href = inner  # an "you are leaving this site" link
                    break
        except ValueError:
            return
        self.links.add(href)
        if own:
            self.own.add(href)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("a", "link") and attrs.get("href"):
            own = "me" in (attrs.get("rel") or "").lower().split()
            if tag == "a" or own:
                self.add(attrs["href"], own)
        if tag in HIDDEN:
            self.hidden += 1
        elif tag == "html":
            self.lang = attrs.get("lang") or ""
        elif tag == "meta" and (attrs.get("name") or attrs.get("property") or "").lower() in ("description", "og:description"):
            self.text.append(attrs.get("content") or "")
        self.data = [] if tag == "script" and attrs.get("type") == "application/ld+json" else None

    def handle_data(self, data):
        if self.data is not None:
            self.data.append(data)
        elif not self.hidden:
            self.text.append(data)

    def handle_endtag(self, tag):
        if tag in HIDDEN:
            self.hidden = max(0, self.hidden - 1)
        if tag == "script" and self.data:
            try:
                self.same_as(json.loads("".join(self.data)))
            except (ValueError, RecursionError):
                pass
        self.data = None

    def same_as(self, node):
        if isinstance(node, dict):
            for name, scheme in (("email", "mailto:"), ("telephone", "tel:")):
                if isinstance(node.get(name), str):
                    self.links.add(scheme + node[name].removeprefix(scheme).strip())
            links = node.get("sameAs") or []
            for link in [links] if isinstance(links, str) else links:
                if isinstance(link, str) and link.startswith("http"):
                    self.add(link)
        for child in node.values() if isinstance(node, dict) else node if isinstance(node, list) else ():
            self.same_as(child)


def links_in(html, base):
    parser = Links(base)
    try:
        parser.feed(html)
    except Exception:
        pass
    region = country(base, parser.lang)
    links = {link for link in parser.links if not link.lower().startswith("tel:")}
    for link in parser.links - links:
        number = phone(urllib.parse.unquote(link[4:]), region)
        if number:
            links.add("tel:" + number)
    return links | written(" ".join(parser.text), region), parser.own


def country(url, lang=""):
    """The country a page's local phone numbers are from: its address first, then its language tag."""
    end = (urllib.parse.urlsplit(url).hostname or "").rsplit(".", 1)[-1].lower()
    if end not in COUNTRIES and len(end) == 2:
        return end.upper()
    if COUNTRIES.get(end):
        return COUNTRIES[end]
    match = re.fullmatch(r"[a-z]{2,3}[-_]([A-Z]{2})", lang.strip())
    return match[1] if match and match[1] != "US" else HOME_COUNTRY  # en-US is often just the default


def phone(text, region):
    """The full number in +31... form, or None when it can't be a real one."""
    text = text.split(";")[0].replace("(0)", "").strip()
    text = "+" + text[2:] if text.startswith("00") else text
    if not phonenumbers:
        return "+" + re.sub(r"\D", "", text) if text.startswith("+") else None
    try:
        number = phonenumbers.parse(text, region)
    except phonenumbers.NumberParseException:
        return None
    if not phonenumbers.is_valid_number(number):
        return None
    return phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)


def written(text, region):
    """Addresses and numbers written as plain text, as links like the clickable ones."""
    found = set()
    for name, host in WRITTEN.findall(text):
        email = name.strip(".") + "@" + re.sub(r"\s*[\[({]dot[\])}]\s*", ".", host, flags=re.I)
        if EMAIL.fullmatch(email):
            found.add("mailto:" + email)
    for match in NUMBER.finditer(text):
        number = None if DATE.match(match[0].lstrip("(")) else phone(match[0], region)
        if number:
            found.add("tel:" + number)
    return found


def archived(url, when):
    """The web archive's copy of a page nearest to a date, as (date, address of the original HTML).

    False when it has no copy, None when it didn't answer.
    """
    query = urllib.parse.urlencode({"url": url.split("://", 1)[-1], "timestamp": when})
    try:
        request = urllib.request.Request("https://archive.org/wayback/available?" + query, headers={"User-Agent": AGENT})
        with urllib.request.urlopen(request, timeout=20) as reply:
            copy = json.load(reply)["archived_snapshots"].get("closest")
        if not copy or copy["status"] != "200" or not copy["timestamp"].isdigit():
            return False
        return copy["timestamp"], f"https://web.archive.org/web/{copy['timestamp']}id_/{url}"
    except (OSError, ValueError, KeyError, TypeError):
        return None


def read(url, handle_from, site_key, user=None, fake=None, contact=False, old=None):
    """What the owner of this page links to, or None if it can't be read or compared."""
    if user and user.lower() not in url.lower():  # the site itself, not a profile on it
        return None
    html = fetch(old or url)
    if html is None:
        return None
    links, own = links_in(html, url)
    if contact:  # people put their email address and number on these
        home = urllib.parse.urlsplit(url).hostname
        for page in sorted({link.split("#")[0] for link in links if link.startswith("http")
                            and urllib.parse.urlsplit(link).hostname == home
                            and CONTACT.search(urllib.parse.urlsplit(link).path)})[:2]:
            more, more_own = links_in(fetch(page) or "", page)
            links |= more
            own |= more_own
    root = urllib.parse.urljoin(url, "/")
    others = [root] if urllib.parse.urlsplit(url).path.strip("/") else []
    if old:  # compare with the site's own pages from the same time
        others = [old[:-len(url)] + root]
    elif user and user.lower() in url.lower():
        others.append(re.sub(re.escape(user), fake, url, flags=re.I))
    pages = [page for page in (fetch(other, True) for other in others) if page is not None]
    if others and not pages:
        return None
    for page in pages:
        common, _ = links_in(page, root)
        links -= common
        own -= common
    here = site_key(url, user or "")
    accounts = {link for link in links if handle_from(link) and site_key(link, "") != here}
    if others and user and user.lower() in url.lower():  # a profile page: drop the site's own accounts
        brand = here.split(".")[0]
        accounts = {link for link in accounts if len(brand) < 4 or brand not in handle_from(link).lower()}
    if len(accounts) > MANY:
        accounts &= own
    websites = {link for link in own if link.startswith("http") and not handle_from(link)
                and site_key(link, "") != here}
    emails, phones = set(), set()
    for link in links:
        scheme, _, rest = link.partition(":")
        rest = urllib.parse.unquote(rest).split("?")[0].strip()
        if scheme.lower() == "mailto" and EMAIL.fullmatch(rest) and not ROLE.match(rest) and not FILES.search(rest):
            emails.add(rest.lower())
        elif scheme.lower() == "tel" and rest.startswith("+"):
            phones.add("+" + re.sub(r"\D", "", rest))
    return {"accounts": sorted(accounts | websites), "emails": sorted(emails)[:3] if len(emails) <= MANY else [],
            "phones": sorted(phones)[:2] if len(phones) <= 3 else []}
