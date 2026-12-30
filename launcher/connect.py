#!/usr/bin/env python3
"""Lets you log in to Telegram and Instagram for OSINT Web. Run it with "Connect accounts.cmd".

Everything you type stays on this PC, in files only your Ubuntu user can read.
"""
import getpass
import os
import re
import subprocess
from pathlib import Path

HOME = Path.home() / "osint-launcher"
TELE, INSTA = HOME / "src" / "telerecon", HOME / "src" / "osintgram"
TELE_PY, INSTA_PY = (str(HOME / "venvs" / n / "bin" / "python") for n in ("telerecon", "osintgram"))
# Osintgram insists on a username and password, but only uses the saved session.
SESSION_ONLY = {"INSTAGRAM_USERNAME": "saved-session", "INSTAGRAM_PASSWORD": "not-saved"}
KEYS = INSTA / "config" / "credentials.ini"
SESSION = INSTA / "config" / "instagrapi_session.json"

TELEGRAM_LOGIN = """
import details
from telethon.sync import TelegramClient
client = TelegramClient('session_name', details.apiID, details.apiHash)
client.start(phone=details.number)
print('\\nTelegram is connected.')
client.disconnect()
"""


def private(*paths):
    for path in paths:
        if path.exists():
            path.chmod(0o600)


def telegram():
    print("\nGet an API ID and API hash at https://my.telegram.org (API development tools).")
    print("A spare Telegram account is safer than your main one.\n")
    api_id = input("API ID: ").strip()
    api_hash = getpass.getpass("API hash (hidden while you type): ").strip()
    number = re.sub(r"[\s().-]", "", input("Phone number of that account, with + and country code: "))
    if not (api_id.isdigit() and re.fullmatch(r"[0-9a-fA-F]{32}", api_hash) and re.fullmatch(r"\+\d{7,15}", number)):
        print("\nSomething there doesn't look right. The ID is all digits and the hash has 32 characters.")
        return
    (TELE / "details.py").write_text(f'apiID = "{api_id}"\napiHash = "{api_hash}"\nnumber = "{number}"\n')
    private(TELE / "details.py")
    print("\nTelegram will now send you a login code.")
    subprocess.run([TELE_PY, "-c", TELEGRAM_LOGIN], cwd=TELE)
    private(*TELE.glob("*.session*"))


def instagram():
    subprocess.run([INSTA_PY, str(Path(__file__).resolve().parent / "instagram_login.py")], cwd=INSTA)


def disconnect():
    if input("\nRemove all saved Telegram and Instagram logins from this PC? (y/n) ").lower() == "y":
        for path in [KEYS, SESSION, TELE / "details.py", *TELE.glob("*.session*")]:
            path.unlink(missing_ok=True)
        print("Removed. To end the logins fully, also log this device out in Telegram and Instagram.")


def full_osintgram():
    print("\nOpen http://localhost:8000 in your browser. Press Ctrl+C here to stop it.")
    print("If you already run your own copy on that port, close it first.\n")
    subprocess.run([INSTA_PY, "-m", "uvicorn", "src.web.app:app", "--host", "127.0.0.1", "--port", "8000"], cwd=INSTA, env=dict(os.environ, **SESSION_ONLY))


def full_telerecon():
    if not (TELE / "details.py").exists():
        print("\nConnect Telegram first (option 1).")
        return
    env = dict(os.environ, PATH=str(Path(TELE_PY).parent) + os.pathsep + os.environ["PATH"])
    subprocess.run([TELE_PY, "launcher.py"], cwd=TELE, env=env)


def main():
    os.umask(0o077)
    options = {"1": ("Connect Telegram (Telerecon)", telegram),
               "2": ("Connect Instagram with a spare account (Osintgram)", instagram),
               "3": ("Open the full Osintgram", full_osintgram),
               "4": ("Open the full Telerecon menu", full_telerecon),
               "5": ("Remove saved logins", disconnect)}
    while True:
        print("\nOSINT Web: connect accounts\n")
        for key, (label, _) in options.items():
            print(f"  {key}. {label}")
        choice = input("\nPick a number, or press Enter to quit: ").strip()
        if not choice:
            return
        if choice in options:
            try:
                options[choice][1]()
            except KeyboardInterrupt:
                print()


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        pass
