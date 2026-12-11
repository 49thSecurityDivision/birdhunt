#!/usr/bin/env python3
"""
=============================================================================
BIRDHUNT - "PEEK NEST": PRINT THE CREDENTIALS STORED IN NEST.YAML
=============================================================================
Every rotated password (Egg Candler, quail, turkey, Wazuh admin) is synced
into nest.yaml. This prints them in one block, ready to paste into team chat,
without opening the inventory (it also holds the jumpbox sudo password,
which is never printed here).

Usage:
  ./peek_nest.sh                 every stored credential, grouped by host
  ./peek_nest.sh HOST            one host (name or IP; wildcards such as 'win*' work)
  ./peek_nest.sh HOST USER       only that password, nothing else (pipe it: | xclip -sel clip)
  ./peek_nest.sh -i FILE ...     read another inventory file
"""

import argparse
import fnmatch
import sys
from pathlib import Path

import yaml

GROUP_ORDER = ("linux", "windows")


def find_nest(explicit=None):
    if explicit:
        return Path(explicit)
    base_dir = Path(__file__).resolve().parent.parent
    for candidate in (Path("nest.yaml"), Path("nest.yml"), base_dir / "nest.yaml"):
        if candidate.exists():
            return candidate
    return base_dir / "nest.yaml"


def iter_hosts(data):
    """(group, host name, host dict, group vars) for every host, Linux and Windows first."""
    children = ((data.get("all") or {}).get("children") or {}) if isinstance(data.get("all"), dict) else {}
    groups = [g for g in GROUP_ORDER if g in children] + [g for g in children if g not in GROUP_ORDER]
    for group in groups:
        gdata = children.get(group)
        if not isinstance(gdata, dict):
            continue
        gvars = gdata.get("vars") if isinstance(gdata.get("vars"), dict) else {}
        hosts = gdata.get("hosts") if isinstance(gdata.get("hosts"), dict) else {}
        for name, info in hosts.items():
            yield group, name, (info if isinstance(info, dict) else {}), gvars


def login_name(info, gvars):
    user = str(info.get("ansible_user") or gvars.get("ansible_user") or "root")
    return user.split("\\")[-1].split("@")[0]


def matches(name, info, pattern):
    return fnmatch.fnmatchcase(name, pattern) or fnmatch.fnmatchcase(str(info.get("ansible_host", "")), pattern)


def describe(group, name, info):
    ip = info.get("ansible_host")
    label = f"{name} ({ip})" if ip and ip != name else name
    extra = group
    if info.get("domain") and group == "windows":
        extra += f", domain {info['domain']}"
    return f"{label} - {extra}"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="peek_nest.sh",
        description="Print the credentials stored in nest.yaml (for team chat).",
    )
    parser.add_argument("host", nargs="?", help="host name or IP (wildcards allowed)")
    parser.add_argument("user", nargs="?", help="print only this user's password")
    parser.add_argument("-i", "--inventory", metavar="FILE", help="inventory file (default: nest.yaml)")
    args = parser.parse_args(argv)

    path = find_nest(args.inventory)
    try:
        with open(path) as f:
            data = yaml.safe_load(f) or {}
    except OSError as e:
        sys.stderr.write(f"[-] Cannot read {path}: {e}\n")
        return 1

    hosts = list(iter_hosts(data))
    if args.host:
        selected = [h for h in hosts if matches(h[1], h[2], args.host)]
        if not selected:
            names = ", ".join(h[1] for h in hosts) or "(none)"
            sys.stderr.write(f"[-] No host matches '{args.host}'. Hosts in {path.name}: {names}\n")
            return 1
    else:
        selected = hosts

    if args.user:
        found = []
        for group, name, info, gvars in selected:
            upw = info.get("user_passwords") or {}
            exact = [u for u in upw if u == args.user]
            loose = exact or [u for u in upw if u.lower() == args.user.lower()
                              or u.split("\\")[-1].lower() == args.user.lower()]
            for u in loose[:1]:
                found.append((name, u, upw[u]))
        if not found:
            sys.stderr.write(f"[-] No stored password for '{args.user}' on {args.host}.\n")
            return 1
        if len(found) > 1:
            where = ", ".join(n for n, _, _ in found)
            sys.stderr.write(f"[-] '{args.user}' has passwords on several hosts ({where}); name one host.\n")
            return 1
        sys.stdout.write(f"{found[0][2]}\n")
        return 0

    empty = []
    printed = False
    lines = []
    for group, name, info, gvars in selected:
        upw = info.get("user_passwords") or {}
        if not upw:
            empty.append(name)
            continue
        login = login_name(info, gvars)
        lines.append(describe(group, name, info))
        for user in sorted(upw, key=lambda u: (u.lower() != login.lower(), u.lower())):
            lines.append(f"  {user:<24} {upw[user]}")
        printed = True

    if printed:
        print("============================== CREDENTIALS ==============================")
        print("\n".join(lines))
        print("=========================================================================")
    if empty:
        print(f"No rotated passwords stored yet for: {', '.join(empty)}")
    if not printed and not empty:
        print(f"No hosts in {path}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
