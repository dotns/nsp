"""Check committed repository text using the configured policy checker."""

import argparse
import subprocess


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("checker")
parser.add_argument("config")
parser.add_argument("repository")
parser.add_argument("base")
parser.add_argument("revision")
args = parser.parse_args()

command = [
    args.checker,
    "hygiene",
    "--config",
    args.config,
    "--repo",
    args.repository,
    "--range",
]

for revision in (args.base, args.revision):
    result = subprocess.run(command + [f"{args.base}..{revision}"], check=False)
    if result.returncode:
        raise SystemExit(result.returncode)
