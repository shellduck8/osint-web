"""Runs Holehe's checks 20 at a time. Its own command starts all of them at once, and most fail."""
import sys
from types import SimpleNamespace

import httpx
import trio
from holehe import core

# Leaves out the modules that go through a site's password-recovery flow.
OPTIONS = SimpleNamespace(nopasswordrecovery=True)


async def main(email):
    checks = core.get_functions(core.import_submodules("holehe.modules"), OPTIONS)
    limit = trio.CapacityLimiter(20)
    answered = 0

    async def check(module, client):
        nonlocal answered
        async with limit:
            out = []
            try:
                with trio.move_on_after(25):
                    await module(email, client, out)
            except Exception:
                return
        for row in out:
            if not row.get("rateLimit"):
                answered += 1
                if row.get("exists"):
                    print(f"[+] {row['domain']}", flush=True)

    async with httpx.AsyncClient(timeout=10) as client:
        async with trio.open_nursery() as nursery:
            for module in checks:
                nursery.start_soon(check, module, client)
    print(f"Answered: {answered} of {len(checks)}")


trio.run(main, sys.argv[1])
