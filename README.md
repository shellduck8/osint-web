# OSINT Web

A local launcher that shows where **your own** username, email address and phone number turn up online. It runs a set of free OSINT tools side by side and draws what they find as a spider web in your browser.

It runs on your own PC. The page is only reachable from that PC, at `http://localhost:8765`.

## What it does

- Runs many username, email and phone tools from one page, and merges their results per site.
- Rates each match as strong, likely, weak or probably false. Tools are also tested with a made-up name, so sites that "find" everyone are marked.
- Reads public profiles for links, email addresses and phone numbers, and follows those as new leads.
- Waits at uncertain accounts until you choose **This is mine**.
- Starts with a quick pass and lets you decide where to search deeper.
- Names the data breaches you are listed in and which kinds of data leaked, not the leaked data itself.
- Exports the results as CSV, and your own numbers as a contacts file.

## What you need

- Windows with WSL2 and an Ubuntu distribution named `Ubuntu`
- Python 3 in Ubuntu (the server only uses the standard library)
- The tools you want to use, installed separately. A tool that is missing shows up as "Not installed" and is skipped.

## Tools

The tools are not part of this repository. The launcher looks for them in two places inside Ubuntu:

| Place | Tools |
|---|---|
| On the `PATH` | Sherlock, GoSearch, Socialscan, socid-extractor |
| `~/osint-launcher/venvs/<name>/` | Maigret, User Scanner, Naminter, NExfil, Blackbird, Social Analyzer, Helix, Holehe, mosint, phonsint, Osintgram, Telerecon, and `phone` for Ignorant and Mr.Holmes |

Blackbird, Mr.Holmes, Osintgram and Telerecon also need their source in `~/osint-launcher/src/`. Keybase and LeakCheck lookups are built in.

Each tool has its own environment, so their dependencies don't clash. With [uv](https://docs.astral.sh/uv/) that looks like this:

```bash
uv venv --python 3.12 ~/osint-launcher/venvs/maigret
uv pip install --python ~/osint-launcher/venvs/maigret/bin/python maigret
```

Many of these tools are listed in [awesome-osint-arsenal](https://github.com/rawfilejson/awesome-osint-arsenal).

## Start

Double-click `OSINT Web.cmd`. It starts the server in Ubuntu and opens the page. Keep its window open while you use it.

Or start it yourself from the `launcher` folder:

```bash
python3 server.py
```

Set `OSINT_WEB_PORT` to use another port.

Osintgram and Telerecon need a login. Use the connect buttons on the page or `Connect accounts.cmd`, and use a spare account: Instagram and Telegram can lock accounts that tools log in with.

## Where your data is kept

Scans, logins, API keys and settings are kept in `~/osint-launcher/` in Ubuntu, outside this repository. Never commit that folder. The `.gitignore` also blocks common key, login and export files in case one ends up here.

The tools contact the sites they check, so those sites can see your IP address and the name you search for.

## Use it responsibly

Only look up yourself, or people who have agreed to it. Collecting contact details about other people without a good reason can break privacy laws such as the GDPR, and the terms of the sites involved. A match is not proof: many people share a username.
