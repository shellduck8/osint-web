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
- Guesses which email addresses you may have made from your names and usernames, so you can check old ones you forgot.
- Searches dark web indexes for your own emails, numbers, usernames and names, only while your VPN and Tor are both on.
- Exports the results as CSV, and your own numbers as a contacts file.
- Runs tools again that failed, got no answer or ran out of time.

## What you need

- Windows with WSL2 and an Ubuntu distribution named `Ubuntu`
- Python 3 in Ubuntu (the server only uses the standard library)
- The tools you want to use, installed separately. A tool that is missing shows up as "Not installed" and is skipped.

Run the commands below from the folder of this repository. The package versions are in `requirements/`, and Dependabot suggests newer ones once a month.

## Tools

The tools are not part of this repository. The launcher looks for them in two places inside Ubuntu:

| Place | Tools |
|---|---|
| On the `PATH` | Sherlock, GoSearch, Socialscan, socid-extractor |
| `~/osint-launcher/venvs/<name>/` | Maigret, User Scanner, Naminter, NExfil, Blackbird, Social Analyzer, Helix, Holehe, mosint, phonsint, Osintgram, Telerecon, and `phone` for Ignorant and Mr.Holmes |

[emailGuesser](https://github.com/WhiteHatInspector/emailGuesser) is behind the **Guess emails** tab. It needs its source and an environment:

```bash
git clone https://github.com/WhiteHatInspector/emailGuesser ~/osint-launcher/src/emailguesser
uv venv --python 3.12 ~/osint-launcher/venvs/emailguesser
uv pip install --python ~/osint-launcher/venvs/emailguesser/bin/python -r requirements/emailguesser.txt
```

Only its guesses are used. The Skype and Have I Been Pwned pages it checks them on no longer work for scripts, so it runs without network. LeakCheck and Socialscan check the guesses instead. An address counts as in use when it is in a data breach or registered on a site. That doesn't make it yours, so its web starts unmarked, also with **Assume all are mine** on.

[LeakRecon](https://github.com/egnake/LeakRecon) is behind the **Dark web** tab. It needs Tor, its source and an environment. The launcher starts its own Tor when you connect, so the one that Ubuntu starts by itself can stay off:

```bash
sudo apt install -y tor && sudo systemctl disable --now tor
git clone https://github.com/egnake/LeakRecon ~/osint-launcher/src/leakrecon
git -C ~/osint-launcher/src/leakrecon checkout 3017db4
uv venv --python 3.12 ~/osint-launcher/venvs/leakrecon
uv pip install --python ~/osint-launcher/venvs/leakrecon/bin/python -r requirements/leakrecon.txt
```

Blackbird, Mr.Holmes, Osintgram and Telerecon also need their source in `~/osint-launcher/src/`. Keybase and LeakCheck lookups are built in.

Each tool has its own environment, so their dependencies don't clash. With [uv](https://docs.astral.sh/uv/) that looks like this:

```bash
uv venv --python 3.12 ~/osint-launcher/venvs/maigret
uv pip install --python ~/osint-launcher/venvs/maigret/bin/python -r requirements/maigret.txt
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

## Buttons

| Button | What it does |
|---|---|
| **Search deeper** | Runs the tools that the quick pass kept back, for the names you choose. |
| **Go even deeper** | Searches on from the accounts you marked **This is mine**: other spellings of your username, older copies of your pages and pages that couldn't be read before. |
| **Retry failed** | Runs every tool again that says "Failed" or "No answer". |
| **Continue** | Runs every tool again that reached its time limit or was cut off. The tool starts over, and gets twice as long if it ran out of time. |
| **Remove this web**, **Remove this lead** | Takes it off the graph. You can put it back under **Removed**. |
| **Guess emails** (tab) | Lists addresses you may have made. Pick the full names, usernames and birth years shown by accounts you marked **This is mine**, in the open scan or all scans, or type your own. **Check** looks up to 200 guesses at a time and gives every address that is in use its own web in the open scan. Checked addresses leave the list, so the next click takes new ones. The browser remembers them. Untick **Remove checked emails from the list** to see them or check one again. |
| **Dark web** (tab) | Shows whether your VPN and Tor are on, and searches for what you pick. **Add to web** puts a result, or a number or email in it, into the open scan. |
| **Phone numbers** | Lists the numbers in the open scan. Tick the ones that are yours. |
| **Export contacts** | Saves the ticked numbers as a `.vcf` file for your phone. |
| **Limits** | Sets how much runs at once, how many pages are opened and how long tools may take. More big tools at once can make a scan slower and miss results. |
| **Buster keys** | Saves or clears a Hunter.io API key for Buster. A saved key can't be viewed on the page. |

**Retry failed** and **Continue** are in the Tools section, and only show when there is something to run and no scan is running.

## Dark web searches

- **VPN and Tor are required.** The launcher itself works without them, but **Connect Tor** and **Search** are refused unless Windows sends its internet traffic through a VPN it knows. If it can't tell, that counts as off.
- **It stops by itself.** The VPN is checked before every request and every few seconds. When it goes off, the search and Tor are ended within about 5 seconds. Turn on your VPN's own kill switch too, because it reacts faster.
- **Only this tab uses Tor.** The other tools use your normal connection, also when you look up an email or number that you added from here.
- **Only what is yours.** You can pick emails you typed in, numbers you ticked, and what is on accounts you marked **This is mine**. Guessed addresses count once you mark an account on them.
- **It reads search results only,** from Ahmia, a search engine for dark web sites. LeakRecon's other sources are gone or refuse programs. It never opens the pages or files behind them. So full phone numbers are rare, and finding nothing doesn't prove that nothing leaked.
- **Text that looks like a password, hash, bank or card number is hidden.** This can't recognise every secret.
- Results you don't add are gone when you search again or close the launcher.

## Add your own tools

Extra tools for usernames and email addresses can be added without changing the code. Copy `launcher/manifest.example.json`, fill in your tools, and start the server with the path to your copy:

```bash
TOOLS_MANIFEST=~/osint-launcher/tools.json python3 server.py
```

`OSINT Web.cmd` doesn't set `TOOLS_MANIFEST`, so start the server this way to use your list.

| Field | Meaning |
|---|---|
| `kind` | `username`, `email` or `both` |
| `argv_template` | The program, its arguments, and `"{target}"` once, right after an option such as `--email` |
| `timeout_s` | Whole seconds the tool may take. The time limit under **Limits** also applies. |
| `cwd` | Working folder, relative to `~/osint-launcher/src` |
| `interpreter` | Optional: the Python or other program that runs it |
| `flags` | `json`: include this, so the launcher reads the results. `contact`: can show contact details, so it gets priority. `quick`: also runs in the quick pass. |

A tool can print a web address per line, or one JSON object per line with `site`, `breach`, `note` or `facts`. Other text is shown as a note. If the list has a mistake, none of its tools are loaded and the server window says why.

`launcher/setup_adapters.sh` prepares the two example tools from `manifest.example.json`. It downloads uv if needed, clones the two repositories you name, and makes an environment for each. You still install their dependencies yourself:

```bash
bash setup_adapters.sh <email_tool_repo_url> <dual_tool_repo_url>
```

Only add tools you trust. They run with your own user rights, without a sandbox.

## Where your data is kept

Scans, logins, API keys and settings are kept in `~/osint-launcher/` in Ubuntu, outside this repository. Never commit that folder. The `.gitignore` also blocks common key, login and export files in case one ends up here.

The tools contact the sites they check, so those sites can see your IP address and the name you search for.

## Use it responsibly

Only look up yourself, or people who have agreed to it. Collecting contact details about other people without a good reason can break privacy laws such as the GDPR, and the terms of the sites involved. A match is not proof: many people share a username.

## License

OSINT Web is free software under the [GNU General Public License v3.0](LICENSE). It comes without any warranty.

The tools it runs are separate projects with their own licenses.
