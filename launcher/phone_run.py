"""Phone lookups for OSINT Web, one JSON object per line.

phonsint: runs three of phonsint's checks (Microsoft, Amazon, Zoho), which ask the normal sign-in page
          whether a number has an account. Its Facebook and Instagram checks are left out: they start
          the owner's password recovery.
ignorant: runs Ignorant's own checks (Amazon, Instagram, Snapchat).
holmes:   Mr.Holmes only works through question menus, so this uses its site lists and search
          links directly, with the same number details it shows.

Every hit is repeated with other numbers from the same country. A site that "finds" those too
can't tell numbers apart, so it is reported as false.
"""
import json
import random
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import phonenumbers
from phonenumbers import PhoneNumberFormat as F
from phonenumbers import carrier, geocoder, timezone

LISTS = Path.home() / "osint-launcher" / "src" / "mrholmes" / "Site_lists" / "Phone"
COUNTRY_FILES = {"US": "USA", "IT": "ITA", "DE": "DEU", "FR": "FRA", "RO": "ROU", "CH": "SWIS"}
AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"


def emit(**row):
    print(json.dumps(row), flush=True)


def example(number):
    region = phonenumbers.region_code_for_number(number)
    return phonenumbers.example_number_for_type(region, phonenumbers.PhoneNumberType.MOBILE) \
        or phonenumbers.example_number(region)


def similar(number):
    """A random number of the same country and length, only used on public directory pages."""
    start = phonenumbers.national_significant_number(number)[:-6]
    for _ in range(200):
        other = phonenumbers.parse(f"+{number.country_code}{start}{random.randrange(10**6):06}", None)
        if other != number and phonenumbers.is_valid_number(other):
            return other
    return example(number)


def ignorant(number):
    import httpx
    import trio
    from ignorant.modules.shopping.amazon import amazon
    from ignorant.modules.social_media.instagram import instagram
    from ignorant.modules.social_media.snapchat import snapchat

    fake = example(number)

    async def ask(check, num):
        """True, False, or None when the site gave no usable answer.

        Ignorant counts error and robot-check pages as "found" or "not found", so the last
        reply is checked here too.
        """
        out, replies = [], []

        async def keep(response):
            await response.aread()
            replies.append(response)

        try:
            async with httpx.AsyncClient(timeout=15, follow_redirects=True,
                                         event_hooks={"response": [keep]}) as client:
                await check(phonenumbers.national_significant_number(num), str(num.country_code), client, out)
        except Exception:
            return None
        if not out or out[0]["rateLimit"] or not replies:
            return None
        if replies[-1].status_code >= 400 or "captcha" in replies[-1].text.lower():
            return None
        return bool(out[0]["exists"])

    async def main():
        silent = []
        for check, site in ((amazon, "amazon.com"), (instagram, "instagram.com"), (snapchat, "snapchat.com")):
            found = await ask(check, number)
            if found is None:
                silent.append(site)
            elif found:
                emit(site="https://www." + site, false=await ask(check, fake) is not False)
        if silent:
            emit(note="No usable answer from " + ", ".join(silent))
        return 3 if len(silent) == 3 else 0

    return trio.run(main)


def phonsint(number):
    import asyncio
    from phonsint.core.parser import parse_phone_number
    from phonsint.modules.auth.microsoft import validate_microsoft
    from phonsint.modules.crm.zoho import validate_zoho
    from phonsint.modules.shopping.amazon import validate_amazon

    async def ask(check, num):
        """True, False, or None when the site gave no usable answer."""
        try:
            result = await asyncio.wait_for(check(parse_phone_number(phonenumbers.format_number(num, F.E164))), 40)
        except Exception:
            return None
        return {"TAKEN": True, "AVAILABLE": False}.get(result.status.name)

    async def main():
        silent = []
        for check, site in ((validate_microsoft, "microsoft.com"), (validate_amazon, "amazon.com"),
                            (validate_zoho, "zoho.com")):
            found = await ask(check, number)
            if found is None:
                silent.append(site)
            elif found:
                emit(site="https://www." + site, false=await ask(check, example(number)) is not False)
        if silent:
            emit(note="No usable answer from " + ", ".join(silent))
        return 3 if len(silent) == 3 else 0

    return asyncio.run(main())


def holmes(number):
    import requests

    region = phonenumbers.region_code_for_number(number)
    digits = phonenumbers.format_number(number, F.E164)[1:]
    # Several, because a single random number can happen to be listed for real.
    others = [phonenumbers.format_number(similar(number), F.E164)[1:] for _ in range(5)]
    kinds = {v: k.replace("_", " ").capitalize() for k, v in vars(phonenumbers.PhoneNumberType).items() if k.isupper()}
    emit(facts={
        "International": phonenumbers.format_number(number, F.INTERNATIONAL),
        "National": phonenumbers.format_number(number, F.NATIONAL),
        "Country": geocoder.country_name_for_number(number, "en"),
        "Area": geocoder.description_for_number(number, "en"),
        "Original carrier": carrier.name_for_number(number, "en"),
        "Line type": kinds.get(phonenumbers.number_type(number), ""),
        "Time zone": ", ".join(timezone.time_zones_for_number(number)),
    })
    for line in (LISTS / "Fingerprints.txt").read_text().splitlines():
        if "http" in line:
            emit(search=line[line.index("http"):].strip().replace("{}", digits))

    def found(site, value):
        try:
            page = requests.get(site["url2"].replace("{}", value), headers={"User-Agent": AGENT}, timeout=12)
        except requests.RequestException:
            return None
        if page.status_code in (404, 204, 410):
            return False
        if page.status_code != 200:  # usually a block page, which says nothing about the number
            return None
        if site["Error"] == "Message":
            return site["text"] not in page.text
        if site["Error"] == "Response-Url":
            return page.url != site["response"]
        return True

    def check(site):
        real = found(site, digits)
        return site, real, real and all(found(site, other) is not False for other in others)

    name = COUNTRY_FILES.get(region)
    path = LISTS / "Lookup" / (f"{name}_phone.json" if name else "Undefined.json")
    sites = {s["main"]: s for group in json.loads(path.read_text()) for s in group.values()}
    silent = []
    with ThreadPoolExecutor(6) as pool:
        for site, real, false in pool.map(check, sites.values()):
            if real is None:
                silent.append(site["main"])
            elif real:
                emit(site=site["url"].replace("{}", digits), false=false)
    if silent:
        emit(note="No usable answer from " + ", ".join(silent))
    return 3 if len(silent) == len(sites) else 0


if __name__ == "__main__":
    target = phonenumbers.parse(sys.argv[2], None)
    if not phonenumbers.is_valid_number(target):
        emit(note="This isn't a valid number for its country code")
        sys.exit(3)
    sys.exit({"ignorant": ignorant, "holmes": holmes, "phonsint": phonsint}[sys.argv[1]](target))
