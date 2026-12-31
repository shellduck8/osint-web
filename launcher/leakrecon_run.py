"""Searches dark web indexes with LeakRecon for OSINT Web. One JSON object per line.

LeakRecon supplies the Tor connection, the sources and the search terms. Its own matching isn't used: it
looks for the search term with the quotes still in it, so it misses real hits. Only the search results are
read. The pages behind them are never opened, and text that looks like a secret is hidden.
"""
import asyncio
import json
import re
import sys
from urllib.parse import parse_qs, quote_plus, urljoin, urlparse

import darkweb

TERMS_MOST = 3  # search terms per kind of search
PAUSE = 2  # seconds between requests to the same source
HIDDEN = "[hidden]"


def emit(**row):
    print(json.dumps(row), flush=True)


# ---------------------------------------------------------------- reading results

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
NUMBER = re.compile(r"(?:\+|00)[1-9][\d().-]{7,18}")
SECRETS = [
    re.compile(r"(?i)\b(?:pass(?:word|wd|code)?|pwd|wachtwoord|parola|pin|cvv2?|secret|token|api[ _-]?key|hash|salt|md5|sha\d*)\b\s*(?:is\s+|[:=]\s*|=>\s*)\S+"),
    re.compile(r"\$2[aby]?\$\d\d\$[./A-Za-z0-9]{20,}|\$(?:1|5|6|argon2\w*|P|H)\$\S{8,}"),
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),
    re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"(?<![\w.])[A-Za-z0-9+/_-]{40,}={0,2}(?![\w.])"),  # not onion addresses, which end in .onion
]
CARD = re.compile(r"(?<![\d+])\d(?:[ -]?\d){12,18}(?!\d)")


def is_card(text):
    digits = [int(d) for d in re.sub(r"\D", "", text)][::-1]
    return sum(d if i % 2 == 0 else sum(divmod(2 * d, 10)) for i, d in enumerate(digits)) % 10 == 0


def hide(text, target=""):
    """Leaked lines look like name:password. Only email addresses and full numbers after a name stay readable."""
    def tail(match):
        parts = [part.strip() for part in re.split(r"[:;|]", match[2])[1:]]
        return match[1] + "".join(":" + (part if EMAIL.fullmatch(part) or NUMBER.fullmatch(part) else HIDDEN) for part in parts if part)

    owner = EMAIL.pattern + (rf"|(?<![\w.@-]){re.escape(target)}" if target else "")
    text = re.sub(rf"(?i)({owner})((?:\s?[:;|]\s?[^\s:;|]+)+)", tail, text)
    for secret in SECRETS:
        text = secret.sub(HIDDEN, text)
    return CARD.sub(lambda m: HIDDEN if is_card(m[0]) else m[0], text)


def finder(kind, target):
    """A pattern for the bare target, so that ann@x.com isn't found in joann@x.com."""
    if kind == "phones":
        digits = re.sub(r"\D", "", target)
        return re.compile(r"(?<!\d)" + r"[\s().-]{0,3}".join(digits) + r"(?!\d)")
    words = r"\s+".join(re.escape(word) for word in target.split())
    return re.compile(rf"(?i)(?<![\w.+-]){words}(?![\w-]|\.\w)")


def real_link(href, base):
    """Ahmia links through a page of its own."""
    link = urljoin(base, href)
    link = parse_qs(urlparse(link).query).get("redirect_url", [link])[0]
    return link if urlparse(link).scheme in ("http", "https") else ""


def read(html, source, kind, target):
    """The results on a page that really contain the target, and how many results there were."""
    from bs4 import BeautifulSoup
    soup, find = BeautifulSoup(html, "lxml"), finder(kind, target)
    results, hits = soup.select(source["result_selector"]), []
    for result in results:
        link = next((a for a in result.select(source["link_selector"]) if a.get("href")), None)
        text = " ".join(" ".join(p.get_text(" ") for p in result.select(source["snippet_selector"])).split())
        title = " ".join(link.get_text(" ").split()) if link else ""
        url = real_link(link["href"], source["base_url"]) if link else ""
        match = find.search(text)
        if not url or not (match or find.search(title) or find.search(url)):
            continue
        text = hide(text, target)  # before cutting, so that half a secret can't slip through
        match = find.search(text)
        at = match.start() if match else 0
        cut = text[max(0, at - 200):at + len(target) + 300]
        hits.append({"title": hide(title, target)[:120] or urlparse(url).hostname, "url": url[:500], "text": cut})
    return hits, len(results)


# ---------------------------------------------------------------- searching

LABELS = {"emails": "email", "usernames": "username", "names": "name", "phones": "phone"}
CREDENTIALS = {"breaches": "database", "pastes": "paste", "stealer": "stealer", "forums": "forum"}


def terms(kind, target, search):
    from modules.credential_hunt import CREDENTIAL_DORKS
    from modules.identity_recon import DORKS
    rows = DORKS[LABELS[kind]][:1] if search == "mentions" else CREDENTIAL_DORKS[CREDENTIALS[search]][:TERMS_MOST]
    return [row.replace("{target}", target) for row in rows]


def sources():
    """Ahmia's onion site, with its normal site as a spare. The others in LeakRecon are gone or refuse programs."""
    from modules.darkweb_scraper import SEARCH_ENGINES
    by_name = {source["name"]: source for source in SEARCH_ENGINES}
    return [[by_name["Ahmia"], by_name["Ahmia (Web)"]]]


class Searcher:
    def __init__(self, tor):
        self.tor, self.tokens, self.down = tor, {}, set()

    async def get(self, url):
        """Every request waits for its own VPN check. New Tor circuits often fail once, so it tries again."""
        for wait in (3, 6, 0):
            row = await asyncio.to_thread(darkweb.vpn)
            if not row["on"]:
                raise SystemExit(5)
            reply = await self.tor.get(url, timeout=40)
            if reply is not None:
                return await reply.text()
            await self.tor.reset_circuit_breaker()
            await asyncio.sleep(wait)
        return None

    async def token(self, source):
        """Ahmia only answers when its form's hidden field is sent along."""
        from bs4 import BeautifulSoup
        base = source["base_url"]
        if base not in self.tokens:
            html = await self.get(base + "/")
            field = BeautifulSoup(html or "", "lxml").select_one("form#searchForm input[type=hidden][name]")
            if html is None or field is None:
                return None
            self.tokens[base] = f"&{quote_plus(field['name'])}={quote_plus(field.get('value', ''))}"
        return self.tokens[base]

    async def ask(self, options, term):
        """(source, page) from the first source that answers."""
        for source in options:
            name = source["name"]
            if name in self.down:
                continue
            extra = await self.token(source) if name.startswith("Ahmia") else ""
            if extra is not None:
                html = await self.get(source["base_url"] + source["search_path"].format(query=quote_plus(term)) + extra)
                if html:
                    return source, html
            self.down.add(name)
        return None, None


async def main(job):
    from core.tor_handler import TorHandler
    tor = TorHandler()
    try:
        for wait in (2, 4, None):
            if await tor.verify_tor_connection():
                break
            if wait is None:
                emit(note="Tor doesn't answer.")
                return 3
            await asyncio.sleep(wait)
        if job is None:
            return 0
        rows = [(kind, target, search, term) for kind, target in job["targets"] for search in job["kinds"]
                for term in terms(kind, target, search)]
        searcher, seen, answered, done = Searcher(tor), {}, 0, 0
        groups = sources()
        total = len(rows) * len(groups)
        emit(progress=[0, total])

        async def through(options):
            nonlocal answered, done
            for kind, target, search, term in rows:
                source, html = await searcher.ask(options, term)
                if source:
                    answered += 1
                    for hit in read(html, source, kind, target)[0]:
                        key = (target.lower(), hit["url"])
                        if key not in seen:
                            seen[key] = True
                            emit(hit={"target": target, "kind": kind, "search": search, "source": source["name"], **hit})
                done += 1
                emit(progress=[done, total])
                if all(option["name"] in searcher.down for option in options):
                    emit(note=f"{options[0]['name']} didn't answer, so it was skipped.")
                    done += len(rows) - rows.index((kind, target, search, term)) - 1
                    emit(progress=[done, total])
                    return
                await asyncio.sleep(PAUSE)

        await asyncio.gather(*(through(options) for options in groups))
        return 0 if answered else 3
    finally:
        await tor.close()


if __name__ == "__main__":
    sys.exit(asyncio.run(main(None if "--verify" in sys.argv else json.load(sys.stdin))))
