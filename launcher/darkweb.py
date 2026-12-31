"""Tor, the VPN check and dark web searches for OSINT Web.

Nothing here goes online unless Windows sends its traffic through a VPN and LeakRecon confirms that Tor
works. Anything that can't be checked counts as off. When the VPN drops, the search and Tor are killed.
"""
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOCKS_PORT = 9152  # not Tor's usual 9050 or 9150, so it never uses a Tor it didn't start
CHECK_EVERY = 3  # seconds between VPN checks, which take about a second and a half themselves
KINDS = ("mentions", "breaches", "pastes", "stealer", "forums")
TARGETS_MOST, HITS_MOST = 1000, 5000

POWERSHELL = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
# The adapters Windows would use for both halves of the internet: many VPNs add a route for each half.
ROUTES = ("$ErrorActionPreference='Stop'; foreach ($ip in '1.1.1.1','200.1.1.1') { "
          "$r = Find-NetRoute -RemoteIPAddress $ip | Select-Object -Last 1; "
          "$a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex; "
          "Write-Output ($a.Status.ToString() + '|' + $a.InterfaceDescription) }")
VPNS = {"proton": "Proton VPN", "windscribe": "Windscribe", "mullvad": "Mullvad", "nordlynx": "NordVPN", "nordvpn": "NordVPN",
        "surfshark": "Surfshark", "expressvpn": "ExpressVPN", "cyberghost": "CyberGhost", "private internet access": "PIA",
        "ivpn": "IVPN", "wireguard": "WireGuard", "openvpn": "OpenVPN", "tap-windows": "OpenVPN", "wintun": "VPN"}


def vpn():
    """{"on", "name", "why"}, read from Windows. No website is asked."""
    off = {"on": False, "name": "", "why": "Couldn't check whether a VPN is on, so it counts as off."}
    try:
        result = subprocess.run([shutil.which("powershell.exe") or POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", ROUTES],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                encoding="utf-8", errors="replace", timeout=12, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return off
    rows = [line.strip().partition("|") for line in result.stdout.splitlines() if "|" in line]
    if result.returncode or len(rows) != 2:
        return off
    names = [next((name for word, name in VPNS.items() if word in adapter.lower()), None) if status == "Up" else None
             for status, _, adapter in rows]
    if not all(names):
        return {**off, "why": "Your internet traffic doesn't go through a VPN. Turn it on first."}
    return {"on": True, "name": names[0], "why": ""}


def kill(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


class DarkWeb:
    """One private Tor and one search at a time."""

    def __init__(self, home, python):
        self.data, self.source, self.python = home / "tor", home / "src" / "leakrecon", python
        self.lock = threading.RLock()
        self.tor = self.proc = None
        self.state, self.message = "off", ""
        self.seen = (0, None)  # the last VPN check
        self.checking = threading.Lock()
        self.search = {"running": False, "done": 0, "total": 0, "hits": [], "notes": [], "message": ""}

    # status
    def vpn(self, age=0):
        """A check at most age seconds old. Only the status display uses an older one."""
        with self.checking:
            when, row = self.seen
            if row is None or not age or time.monotonic() - when > age:
                row = vpn()
                self.seen = (time.monotonic(), row)
            return row

    def missing(self):
        if not shutil.which("tor"):
            return "Tor isn't installed yet. The README has the command."
        if not (self.source / "core" / "tor_handler.py").is_file() or not shutil.which(self.python):
            return "LeakRecon isn't installed yet. The README says how."
        return ""

    def status(self):
        row = self.vpn(age=8)
        with self.lock:
            search = {**self.search, "hits": list(self.search["hits"]), "notes": list(self.search["notes"])}
            return {"vpn": row, "tor": {"state": self.state, "message": self.message}, "missing": self.missing(), "search": search}

    # Tor
    def connect(self):
        """Raises ValueError with a message for the user when it may not or can't start."""
        if self.missing():
            raise ValueError(self.missing())
        row = self.vpn()
        if not row["on"]:
            raise ValueError(row["why"])
        with self.lock:
            if self.tor:
                return
            self.data.mkdir(mode=0o700, parents=True, exist_ok=True)
            settings = self.data / "torrc"
            settings.write_text("")
            # IPv4 only, because that is the traffic the VPN check looks at. Tor stops when the launcher does.
            self.tor = tor = subprocess.Popen(
                ["tor", "-f", str(settings), "--defaults-torrc", str(settings), "--SocksPort", f"127.0.0.1:{SOCKS_PORT}",
                 "--DataDirectory", str(self.data / "data"), "--ClientUseIPv6", "0", "--ClientOnly", "1",
                 "--__OwningControllerProcess", str(os.getpid()), "--Log", "notice stdout"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                start_new_session=True)
            self.state, self.message = "starting", "Starting Tor…"
        threading.Thread(target=self._follow_tor, args=(tor,), daemon=True).start()
        threading.Thread(target=self._watch, args=(tor,), daemon=True).start()

    def _follow_tor(self, tor):
        last = ""
        for line in tor.stdout:
            step = re.search(r"Bootstrapped (\d+)%", line)
            if "[err]" in line or "[warn]" in line:
                last = line.split("] ", 1)[-1].strip()[:200]
            if step:
                with self.lock:
                    if self.tor is tor and self.state == "starting":
                        self.message = f"Connecting to Tor, {step[1]}%"
                if step[1] == "100":
                    threading.Thread(target=self._verify, args=(tor,), daemon=True).start()
        tor.wait()
        self.disconnect("Tor stopped." + (f" It said: {last}" if last else ""), tor, failed=True)

    def _verify(self, tor):
        """LeakRecon's own check that traffic really leaves through Tor."""
        try:
            with tempfile.TemporaryDirectory(prefix="osintweb-") as folder:
                good = subprocess.run(self._command("--verify"), env=self._env(), cwd=folder, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=80, check=False).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            good = False
        with self.lock:
            if self.tor is not tor:
                return
            if good:
                self.state, self.message = "on", ""
                return
        self.disconnect("Couldn't confirm that traffic goes through Tor, so it was turned off.", tor, failed=True)

    def _watch(self, tor):
        """Ends everything as soon as the VPN is gone."""
        while self.tor is tor:
            time.sleep(CHECK_EVERY)
            if self.tor is tor and not self.vpn()["on"]:
                self.disconnect("Your VPN went off, so Tor and the search were stopped.", tor, failed=True)

    def disconnect(self, message="", tor=None, failed=False):
        with self.lock:
            if not self.tor or (tor and self.tor is not tor):
                return
            tor, self.tor = self.tor, None
            self.state, self.message = "failed" if failed else "off", message
            self.stop(message or "Stopped, because Tor was disconnected.")
        kill(tor)

    # searching
    def _command(self, *args):
        return [self.python, str(HERE / "leakrecon_run.py"), *args]

    def _env(self):
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        env.update(TOR_PROXY_HOST="127.0.0.1", TOR_PROXY_PORT=str(SOCKS_PORT), PYTHONPATH=str(self.source),
                   PYTHONUNBUFFERED="1", PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
        return env

    def start(self, targets, kinds):
        """targets are [kind, value] pairs that the server found to be the user's own."""
        if not targets or len(targets) > TARGETS_MOST:
            raise ValueError(f"Pick 1 to {TARGETS_MOST} targets.")
        if not kinds or set(kinds) - set(KINDS):
            raise ValueError("Pick what to search for.")
        row = self.vpn()
        if not row["on"]:
            self.disconnect("Your VPN is off, so Tor was stopped.", failed=True)
            raise ValueError(row["why"])
        with self.lock:
            if self.state != "on":
                raise ValueError("Connect Tor first.")
            if self.search["running"]:
                raise ValueError("A search is already running.")
            folder = tempfile.mkdtemp(prefix="osintweb-")  # LeakRecon reads settings from the folder it runs in
            proc = subprocess.Popen(self._command(), env=self._env(), cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace", start_new_session=True)
            self.proc = proc
            self.search = search = {"running": True, "done": 0, "total": 0, "hits": [], "notes": [], "message": ""}
        threading.Thread(target=self._follow, args=(proc, search, folder, targets, kinds), daemon=True).start()

    def _follow(self, proc, search, folder, targets, kinds):
        try:
            try:  # not on the command line, where other programs could read it
                proc.stdin.write(json.dumps({"targets": targets, "kinds": kinds}))
                proc.stdin.close()
            except OSError:
                pass
            for line in proc.stdout:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                with self.lock:
                    if not search["running"]:
                        break
                    if "progress" in row:
                        search["done"], search["total"] = row["progress"]
                    elif "note" in row and row["note"] not in search["notes"]:
                        search["notes"].append(row["note"])
                    elif "hit" in row and len(search["hits"]) < HITS_MOST:
                        search["hits"].append({"id": len(search["hits"]), "added": [], **row["hit"]})
            code = proc.wait()
            with self.lock:
                if search["running"]:
                    search["running"] = False
                    search["message"] = "Done." if code == 0 else "The search stopped early. What it found so far is kept."
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def stop(self, message="Stopped."):
        with self.lock:
            if self.search["running"]:
                self.search["running"], self.search["message"] = False, message
            proc, self.proc = self.proc, None
        if proc and proc.poll() is None:
            kill(proc)
