#!/usr/bin/env python3
"""Run a configured external adapter and emit JSON-line rows for server.Parser."""
import argparse
import json
import subprocess
import sys
from pathlib import Path


def emit(**row):
    print(json.dumps(row), flush=True)


def report(stdout):
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            row = None
        if isinstance(row, dict):
            if any(key in row for key in ("breach", "note", "site", "facts")):
                emit(**{key: row[key] for key in ("breach", "note", "site", "facts") if key in row})
            else:
                emit(facts=row)
        elif line.startswith(("http://", "https://")):
            emit(site=line)
        else:
            emit(note=line)


def main():
    argv = sys.argv[1:]
    try:
        mode_index = argv.index("--mode")
        mode_flag, mode_value = argv[mode_index + 1:mode_index + 3]
    except (ValueError, IndexError):
        raise SystemExit("--mode requires an argument flag and value")
    argv[mode_index:mode_index + 3] = [
        "--mode-flag=" + mode_flag, "--target=" + mode_value,
    ]
    parser = argparse.ArgumentParser()
    parser.add_argument("--runner", required=True)
    parser.add_argument("--cwd", required=True)
    parser.add_argument("--timeout", required=True, type=int)
    parser.add_argument("--mode-flag", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--interpreter")
    parser.add_argument("--before-arg", action="append", default=[])
    parser.add_argument("--arg", action="append", default=[])
    options = parser.parse_args(argv)

    runner = Path(options.runner)
    if not runner.is_file():
        emit(note="Adapter runner does not exist")
        return 4
    try:
        command = [str(runner), *options.before_arg, options.mode_flag, options.target, *options.arg]
        if options.interpreter:
            command = [options.interpreter, str(runner), *options.before_arg,
                       options.mode_flag, options.target, *options.arg]
        result = subprocess.run(
            command,
            cwd=options.cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
            timeout=options.timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        emit(note="Adapter timed out")
        return 3
    except OSError:
        emit(note="Adapter could not be started")
        return 4
    except (ValueError, subprocess.SubprocessError):
        emit(note="Adapter failed")
        return 3

    if not result.stdout:
        emit(note="Adapter returned no output")
        return 3
    report(result.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
