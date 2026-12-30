"""Logs in to Instagram for Osintgram. Started by connect.py, or by server.py with --web.

Only the login session is saved. The password is used once and never written to disk.
"""
import getpass
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import unquote

from instagrapi import Client
from instagrapi.exceptions import TwoFactorRequired

FOLDER = Path.home() / "osint-launcher" / "src" / "osintgram"
SESSION = FOLDER / "config" / "instagrapi_session.json"


METHODS = {"whatsapp": "WhatsApp", "sms": "Text message", "totp": "Authenticator app", "backup_codes": "Backup code"}
PROMPTS = {"whatsapp": "Enter the code Instagram sent you on WhatsApp. It can take a minute to arrive.",
           "sms": "Enter the code Instagram texted you. It can take a minute to arrive.",
           "totp": "Enter the 6-digit code from your authenticator app.",
           "backup_codes": "Enter one of your 8-digit Instagram backup codes."}


def has_whatsapp(client):
    """instagrapi always tells Instagram that WhatsApp isn't installed. This says that it is."""
    send = client.bloks_app

    def bloks_app(app, params, *args, **kwargs):
        if "is_whatsapp_installed" in params.get("client_input_params", {}):
            params["client_input_params"]["is_whatsapp_installed"] = 1
        return send(app, params, *args, **kwargs)

    client.bloks_app = bloks_app


def two_step(client, error, choose, ask):
    """Finishes the login that asked for a code.

    instagrapi only picks a method once it already has a code, so it never makes Instagram send a
    text. This picks the method first and sends the code to the same login.
    """
    context = client._extract_two_step_verification_context(vars(error))
    if not context:
        raise RuntimeError("Instagram asked for a two-step code but gave no way to enter it here.")
    method = choose()
    if method not in METHODS:
        raise RuntimeError("No code method was picked.")
    if method == "whatsapp":
        has_whatsapp(client)
    client.bloks_two_step_verification_entrypoint(context)
    picker = client.bloks_two_step_verification_method_picker(context)
    prompt = PROMPTS[method]
    if method == "whatsapp":
        # instagrapi doesn't document the name for WhatsApp, so use the one Instagram lists.
        names = set(re.findall(r'"(\w*whatsapp\w*)\\*"', json.dumps(picker), re.I)) - {"is_whatsapp_installed"}
        if names and method not in names:
            method = min(names, key=len)
        elif not names:
            prompt = "Instagram didn't list WhatsApp for this login, so a code may not arrive. " + prompt
    client.bloks_two_step_verification_select_method(context, selected_method=method)
    if method == "backup_codes":
        client.bloks_two_step_verification_enter_backup_code(context)
    help_text = PROMPTS.get(method, PROMPTS["whatsapp"])
    for _ in range(3):
        code = re.sub(r"[\s-]", "", ask(prompt))
        result = client.bloks_two_step_verification_verify_code(context, code, challenge=method)
        if client.bloks_apply_login_response(result):
            try:
                client.login_flow()  # what the app loads after a login; the login itself is done
            except Exception:
                pass
            return
        prompt = "Instagram didn't accept that code. " + help_text
    raise RuntimeError("Instagram didn't accept the code three times. Wait a while before trying again.")


def choose_in_terminal():
    print("\nHow do you get your two-step code?")
    for number, label in enumerate(METHODS.values(), 1):
        print(f"  {number}. {label}")
    answer = input("Pick 1 to 4: ").strip()
    return list(METHODS)[int(answer) - 1] if answer in ("1", "2", "3", "4") else ""


def with_password(client):
    user = input("Instagram username: ").strip().lstrip("@")
    password = getpass.getpass("Instagram password (hidden while you type): ")
    if not re.fullmatch(r"[\w.]{1,30}", user) or not password:
        sys.exit("\nNothing entered, so nothing was saved.")
    client.challenge_code_handler = lambda name, choice: input(
        f"Instagram sent a code to {name} ({getattr(choice, 'name', choice)}). Code: ").strip()
    print("\nLogging in...")
    try:
        client.login(user, password)
    except TwoFactorRequired as error:
        two_step(client, error, choose_in_terminal, lambda prompt: input(f"{prompt}\nCode: "))


def with_browser(client):
    print("\nIn the browser where the spare account is logged in, open instagram.com and press F12.")
    print("Firefox or LibreWolf: Storage > Cookies. Chrome or Edge: Application > Cookies.")
    print("Copy the value of the cookie named sessionid. Treat it like a password.\n")
    value = unquote(getpass.getpass("sessionid (hidden while you paste): ").strip().strip('"'))
    if not re.fullmatch(r"\d+:\S{20,}", value):
        sys.exit("\nThat doesn't look like a sessionid. Nothing was saved.")
    print("\nChecking it...")
    client.login_by_sessionid(value)


def save(client):
    if not client.user_id:
        return False
    SESSION.unlink(missing_ok=True)  # so the new file gets private permissions
    client.dump_settings(SESSION)
    SESSION.chmod(0o600)
    return True


def no_password_change(name):
    raise RuntimeError("Instagram wants a new password for this account. Set it on instagram.com first.")


def web():
    """Talks to server.py in JSON lines. The login arrives on stdin, never on the command line."""
    def say(state, message=""):
        print(json.dumps({"state": state, "message": message}), flush=True)

    def ask_code(message, state="code"):
        say(state, message)
        code = re.sub(r"\s", "", json.loads(sys.stdin.readline())["code"])
        say("working")
        return code

    login = json.loads(sys.stdin.readline())
    client = Client()
    client.change_password_handler = no_password_change
    client.challenge_code_handler = lambda name, choice: ask_code(
        f"Instagram sent a code to this account ({getattr(choice, 'name', choice)}).")
    try:
        if login.get("sessionid"):
            client.login_by_sessionid(unquote(login["sessionid"].strip().strip('"')))
        else:
            try:
                client.login(login["username"], login["password"])
            except TwoFactorRequired as error:
                two_step(client, error, lambda: ask_code("How do you get your two-step code?", "choose"), ask_code)
        if save(client):
            return say("done", f"Connected as @{client.username}.")
        say("failed", "Instagram didn't return a login.")
    except Exception as error:
        say("failed", f"Instagram refused the login: {str(error)[:300] or type(error).__name__}")


def main():
    os.umask(0o077)
    if "--web" in sys.argv:
        return web()
    print("\nInstagram can lock accounts that are used by tools like this.")
    print("Use a spare account, never your main one.\n")
    print("  1. Log in with username and password")
    print("  2. Use a login from my browser (if 1 is blocked)")
    choice = input("\nPick 1 or 2: ").strip()
    if choice not in ("1", "2"):
        sys.exit("\nNothing was saved.")
    client = Client()
    client.change_password_handler = no_password_change
    try:
        (with_password if choice == "1" else with_browser)(client)
    except Exception as error:
        print(f"\nInstagram refused the login: {type(error).__name__}: {str(error)[:300]}")
        if choice == "1":
            print("Don't keep retrying. Log in once in your browser, then come back and pick 2.")
        sys.exit(1)
    if not save(client):
        sys.exit("\nInstagram didn't return a login. Nothing was saved.")
    print(f"\nInstagram is connected as @{client.username}. Scan your username again in OSINT Web.")


if __name__ == "__main__":
    main()
