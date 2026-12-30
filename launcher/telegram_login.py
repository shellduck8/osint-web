"""Logs in to Telegram for Telerecon. Started by server.py, which it talks to in JSON lines.

The login arrives on stdin, never on the command line. The API ID, API hash and phone number are
saved because Telerecon needs them. The codes and the two-step password are not.
"""
import asyncio
import json
import os
import re
import sys
from pathlib import Path

from telethon import TelegramClient, errors

FOLDER = Path.home() / "osint-launcher" / "src" / "telerecon"
DETAILS, SESSION = FOLDER / "details.py", FOLDER / "session_name.session"
NEW = FOLDER / "new_login.session"  # replaces the old login only once it works


def say(state, message=""):
    print(json.dumps({"state": state, "message": message}), flush=True)


def ask(state, message):
    say(state, message)
    answer = json.loads(sys.stdin.readline())["code"]
    say("working")
    return answer


async def sign_in(client, phone):
    sent = await client.send_code_request(phone)
    where = {"SentCodeTypeApp": "in the Telegram app, in the chat named Telegram",
             "SentCodeTypeSms": "by text message", "SentCodeTypeCall": "in a phone call",
             "SentCodeTypeEmailCode": "by email"}.get(type(sent.type).__name__, "in the Telegram app or by text message")
    prompt = f"Telegram sent a login code {where}. Type it here."
    for _ in range(3):
        try:
            return await client.sign_in(phone, re.sub(r"\D", "", ask("code", prompt)))
        except errors.PhoneCodeInvalidError:
            prompt = "That code wasn't right. Check it and type it again."
        except errors.SessionPasswordNeededError:
            break
    else:
        raise RuntimeError("The code was wrong three times. Wait a while before trying again.")
    prompt = "This account has a two-step password. Type it here."
    for _ in range(3):
        try:
            return await client.sign_in(password=ask("password", prompt))
        except errors.PasswordHashInvalidError:
            prompt = "That password wasn't right. Try again."
    raise RuntimeError("The password was wrong three times. Wait a while before trying again.")


async def login():
    row = json.loads(sys.stdin.readline())
    api_id, api_hash, phone = row["api_id"], row["api_hash"], row["phone"]
    NEW.unlink(missing_ok=True)
    client = TelegramClient(str(NEW), int(api_id), api_hash)
    try:
        await client.connect()
        await sign_in(client, phone)
        me = await client.get_me()
        await client.disconnect()
        os.replace(NEW, SESSION)
        SESSION.chmod(0o600)
        DETAILS.unlink(missing_ok=True)  # so the new file gets private permissions
        DETAILS.touch(mode=0o600)
        DETAILS.write_text(f"apiID = {api_id!r}\napiHash = {api_hash!r}\nnumber = {phone!r}\n")
        say("done", f"Connected as {('@' + me.username) if me.username else me.first_name}.")
    except errors.ApiIdInvalidError:
        say("failed", "Telegram doesn't know that API ID and hash. Copy both again from my.telegram.org.")
    except (errors.PhoneNumberInvalidError, errors.PhoneNumberUnoccupiedError):
        say("failed", "There is no Telegram account with that phone number. Create it in the Telegram app first.")
    except errors.FloodWaitError as error:
        say("failed", f"Too many attempts. Telegram asks you to wait {error.seconds // 60 + 1} minutes.")
    except Exception as error:
        say("failed", f"Telegram refused the login: {str(error)[:300] or type(error).__name__}")
    finally:
        await client.disconnect()
        NEW.unlink(missing_ok=True)


async def logout():
    """Also ends the login on Telegram's side."""
    try:
        details = {}
        exec(DETAILS.read_text(), details)
        client = TelegramClient(str(SESSION), int(details["apiID"]), details["apiHash"])
        await client.connect()
        await client.log_out()
    except Exception:
        pass  # server.py removes the files either way


if __name__ == "__main__":
    os.umask(0o077)
    asyncio.run(logout() if "--logout" in sys.argv else login())
