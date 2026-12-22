"""Checks shared by the fork workflows on verified PR checkouts."""

import argparse
import json
from pathlib import Path
import re
import subprocess


def pair():
    manifest = Path("Cargo.toml")
    source = manifest.read_text(encoding="utf-8")
    dependency = re.compile(
        r'^rustic_(backend|core|testing) = \{ git = "https://github.com/rustic-rs/rustic_core"',
        re.MULTILINE,
    )

    def use_checkout(match):
        crate = match.group(1)
        return f'rustic_{crate} = {{ path = "../paired-core/crates/{crate}"'

    patched, count = dependency.subn(use_checkout, source)
    if count != 3:
        raise SystemExit(f"Expected three paired Core packages, found {count}")
    manifest.write_text(patched, encoding="utf-8")
    subprocess.run(["cargo", "metadata", "--format-version", "1"], check=True, stdout=subprocess.DEVNULL)


def style(base):
    paths = subprocess.check_output(
        ["git", "diff", "-z", "--name-only", "--diff-filter=AM", base, "HEAD"],
    ).decode("utf-8").split("\0")
    text_files = [path for path in paths if Path(path).suffix in {".md", ".toml", ".json"}]
    if text_files:
        subprocess.run(["npx", "--yes", "dprint@0.67.1", "check", "--", *text_files], check=True)


def clippy(base):
    run = subprocess.run(
        [
            "cargo", "clippy", "--locked", "--all-targets", "--features",
            "release", "--message-format=json", "--", "-D", "warnings",
        ],
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    errors = []
    for line in run.stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            print(line)
            continue
        if event.get("reason") != "compiler-message":
            continue
        message = event["message"]
        if message.get("rendered"):
            print(message["rendered"], end="")
        if message["level"] == "error":
            errors.append(message)

    if run.returncode == 0:
        return

    # This exact test-only lint also fails on upstream main with recent Clippy.
    unchanged = subprocess.run(
        ["git", "diff", "--quiet", base, "HEAD", "--", "src/filtering.rs"],
    ).returncode == 0

    def upstream_lint(message):
        return (
            (message.get("code") or {}).get("code") == "clippy::field_reassign_with_default"
            and any(
                span["is_primary"]
                and span["file_name"] == "src/filtering.rs"
                and span["line_start"] == 431
                for span in message["spans"]
            )
        )

    if unchanged and errors and all(map(upstream_lint, errors)):
        warning = "Clippy reports only the existing upstream lint in src/filtering.rs:431."
        print(f"::warning file=src/filtering.rs,line=431::{warning}")
        return
    raise SystemExit(run.returncode)


parser = argparse.ArgumentParser()
parser.add_argument("step", choices=["pair", "style", "clippy"])
parser.add_argument("--base")
args = parser.parse_args()
if args.step == "pair":
    pair()
elif not args.base:
    parser.error("--base is required")
elif args.step == "style":
    style(args.base)
else:
    clippy(args.base)
