#!/usr/bin/env python3
"""Publish a Verqod release, or refuse. Published releases can't be changed.

usage: scripts/release.py 1.2.3 [--publish]

Without --publish it only checks. The release text comes from CHANGELOG.md.
"""
import json
import re
import subprocess
import sys

REPO = "OnurrUgur/verqod"
CHECKS = {"package", "intel", "secrets"}


def run(*args):
    """Any failing command ends the release."""
    done = subprocess.run(args, text=True, capture_output=True)
    if done.returncode != 0:
        raise SystemExit(f"refused: {' '.join(args[:4])} failed: {done.stderr.strip()}")
    return done.stdout.strip()


def refuse_unless(condition, reason):
    if not condition:
        raise SystemExit(f"refused: {reason}")


def main():
    args = [a for a in sys.argv[1:] if a != "--publish"]
    refuse_unless(len(args) == 1 and re.fullmatch(r"\d+\.\d+\.\d+", args[0]), "give one version such as 1.2.3")
    version = args[0]

    run("git", "fetch", "--quiet", "--tags", "origin", "main")
    commit = run("git", "rev-parse", "FETCH_HEAD")
    tree = run("git", "rev-parse", f"{commit}^{{tree}}")
    tags = run("git", "ls-remote", "--tags", "origin").splitlines()
    refuse_unless(not any(t.endswith(f"refs/tags/{version}") for t in tags), f"{version} already exists")

    # The mistake behind 0.1.1: a new number on code that was already released.
    for line in tags:
        name = line.split("refs/tags/")[1]
        if not name.endswith("^{}"):
            refuse_unless(run("git", "rev-parse", f"{name}^{{tree}}") != tree,
                          f"main has the same code as {name}; is the pull request merged?")

    def at_commit(path):
        return run("git", "show", f"{commit}:{path}")

    section = re.search(rf"^## \[{re.escape(version)}\] - \d{{4}}-\d{{2}}-\d{{2}}\n(.*?)(?=^## \[|^\[Unreleased\]:)",
                        at_commit("CHANGELOG.md"), re.M | re.S)
    refuse_unless(section and section[1].strip(), f"CHANGELOG.md on main has no text for {version}")
    upgrade = re.search(rf"^### {re.escape(version)}\n(.*?)(?=^### |\Z)", at_commit("docs/UPGRADING.md"), re.M | re.S)
    refuse_unless(upgrade and upgrade[1].strip(), f"docs/UPGRADING.md on main doesn't say how to move to {version}")
    for path in ("README.md", "docs/INTEGRATION.md"):
        refuse_unless(f'exact: "{version}"' in at_commit(path), f"{path} on main doesn't install {version}")

    runs = json.loads(run("gh", "api", f"repos/{REPO}/commits/{commit}/check-runs?per_page=100"))["check_runs"]
    results = {r["name"]: r["conclusion"] for r in runs if r["app"]["slug"] == "github-actions"}
    for check in sorted(CHECKS):
        refuse_unless(results.get(check) == "success", f"check '{check}' on {commit[:10]} is {results.get(check) or 'not finished'}")

    print(f"{version} -> {commit}\ntree {tree}\nchecks passed: {', '.join(sorted(CHECKS))}\n\n{section[1].strip()}\n\nUpgrading:\n{upgrade[1].strip()}")
    if "--publish" not in sys.argv:
        print("\nChecked only. Add --publish to release it.")
        return
    preview = version.startswith("0.")
    notes = (("Developer preview. **Not for production updates yet.**\n\n" if preview else "") + section[1].strip() +
             "\n\n## Upgrading\n\n" + upgrade[1].strip() + f'\n\n```swift\n.package(url: "https://github.com/{REPO}.git", exact: "{version}")\n```')
    print(run("gh", "release", "create", version, "-R", REPO, "--target", commit, *(["--prerelease"] if preview else ["--latest"]),
              "--title", f"Verqod {version}" + (" (developer preview)" if preview else ""), "--notes", notes))
    tagged = run("git", "ls-remote", "origin", f"refs/tags/{version}").split()
    refuse_unless(tagged and tagged[0] == commit, f"tag {version} doesn't point to {commit}; correct the release notes now")


main()
