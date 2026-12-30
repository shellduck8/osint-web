"""Osintgram and Telerecon profile lookups for OSINT Web, one JSON object per line.

They use the logins saved by connect.py and never ask for one. Exit code 4 means "log in first".
"""
import asyncio
import contextlib
import io
import json
import os
import re
import sys
from pathlib import Path

SRC = Path.home() / "osint-launcher" / "src"


def emit(**row):
    print(json.dumps(row), flush=True)


def osintgram(user):
    folder = SRC / "osintgram"
    os.chdir(folder)  # Osintgram reads its key from config/ here
    sys.path.insert(0, str(folder))
    from src import osint_service as api

    try:
        login = json.loads(Path("config/instagrapi_session.json").read_text())
        if not (login.get("authorization_data") or {}).get("ds_user_id"):
            return 4  # without it Osintgram would try to log in again
    except (OSError, ValueError):
        return 4
    # Osintgram insists on a username and password, but only uses the saved session.
    os.environ.update(INSTAGRAM_USERNAME="saved-session", INSTAGRAM_PASSWORD="not-saved")
    try:
        info = api.build_service(user, "instagrapi").get_user_info()
    except api.TargetNotFoundError:
        return 0
    except api.OsintServiceError as error:
        if re.search(r"login_required|challenge|checkpoint|login required", str(error), re.I):
            emit(note="Instagram ended the saved login. Check the spare account, then connect it again.")
            return 4
        emit(note=str(error)[:200])
        return 3
    details = {}
    for key, value in info.items():
        if key == "bio_links":
            value = " ".join(link["url"] for link in value)
        elif key == "biography":
            key = "bio"
        elif key == "profile_pic_url_hd":
            continue
        if value not in (None, "", False):
            details[key] = str(value)
    code, number = info.get("public_phone_country_code"), info.get("public_phone_number")
    if code and number and not str(number).startswith("+"):
        details["public_phone_number"] = f"+{str(code).lstrip('+')}{number}"
    emit(site=f"https://www.instagram.com/{user}", details=details)
    return 0


def telerecon(user):
    if not re.fullmatch(r"[A-Za-z]\w{3,31}", user):
        emit(note="Not a possible Telegram username")
        return 0
    folder = SRC / "telerecon"
    if not (folder / "details.py").exists():
        return 4
    sys.path.insert(0, str(folder))
    import details
    from telethon import TelegramClient
    from userdetails import get_user_information

    async def main():
        client = TelegramClient(str(folder / "session_name"), details.apiID, details.apiHash)
        await client.connect()
        try:
            if not await client.is_user_authorized():
                emit(note="Telegram ended the saved login. Connect it again.")
                return 4
            text = io.StringIO()
            with contextlib.redirect_stdout(text):
                await get_user_information(client, user, user)
        finally:
            await client.disconnect()
        clean = re.sub(r"\x1b\[[0-9;]*m", "", text.getvalue())
        found = dict(re.findall(r"^([A-Z][\w ]+): (.+)$", clean, re.M))
        if "User ID" not in found:
            error = found.get("Error", "")
            if error and not re.search(r"No user has|Cannot find any entity|not occupied|first_name", error):
                emit(note=error[:200])
                return 3
            return 0
        names = [found.pop(k, "N/A") for k in ("First Name", "Last Name")]
        found["Name"] = " ".join(n for n in names if n != "N/A")
        if found.get("Phone Number"):
            found["Phone Number"] = "+" + found["Phone Number"].lstrip("+")
        found.pop("Profile Picture", None)
        emit(site=f"https://t.me/{user}", details={k: v for k, v in found.items() if v and v != "N/A"})
        return 0

    return asyncio.run(main())


if __name__ == "__main__":
    sys.exit({"osintgram": osintgram, "telerecon": telerecon}[sys.argv[1]](sys.argv[2]))
