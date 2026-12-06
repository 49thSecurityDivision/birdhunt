#!/usr/bin/env python3
"""
=============================================================================
BIRDHUNT - ATOMIC NEST.YAML CREDENTIAL SYNCHRONIZER
=============================================================================
Merges rotated passwords (Linux, Windows Local, Active Directory, Wazuh)
back into nest.yaml atomically so nest.yaml is always the single source of
truth for every current credential across the entire competition fleet.
"""

import json
import os
import shutil
import sys
import yaml
from pathlib import Path


def write_private(path, text):
    """Write text to path atomically, readable only by its owner (the inventory holds passwords)."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        # Run as root (e.g. via sudo)? Keep the previous owner (or the folder's), so the
        # operator who runs ansible-playbook can still read the inventory.
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            ref = path if path.exists() else path.parent
            st = os.stat(ref)
            os.fchown(fd, st.st_uid, st.st_gid)
    except OSError:
        pass
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def find_nest_path():
    env_path = os.environ.get("NEST_PATH")
    if env_path:
        return Path(env_path)
    script_dir = Path(__file__).resolve().parent
    base_dir = script_dir.parent
    for candidate in (Path("nest.yaml"), base_dir / "nest.yaml"):
        if candidate.exists():
            return candidate
    return base_dir / "nest.yaml"


def load_payload():
    if len(sys.argv) > 1 and sys.argv[1] != "-":
        with open(sys.argv[1], "r") as f:
            return json.load(f)
    env_json = os.environ.get("BIRD_PASSWORDS_JSON")
    if env_json:
        return json.loads(env_json)
    return json.load(sys.stdin)


def matches_ad_domain(host_entry, ad_domain):
    """Return True if a Windows host entry authenticates via the given AD domain."""
    if not ad_domain:
        return False
    ad_low = ad_domain.lower()
    host_dom = str(host_entry.get("domain", "") or "").lower()
    if host_dom and (host_dom == ad_low or host_dom.startswith(ad_low + ".")):
        return True
    auser = str(host_entry.get("ansible_user", "") or "").lower()
    if f"{ad_low}\\" in auser:
        return True
    if "@" in auser:
        upn_dom = auser.split("@", 1)[1]
        if upn_dom == ad_low or upn_dom.startswith(ad_low + "."):
            return True
    return False


def main():
    payload = load_payload()
    host_updates = payload.get("hosts", {})
    if not host_updates:
        print("No credential updates provided.")
        return

    nest_path = find_nest_path()
    if not nest_path.exists():
        print(f"[-] Warning: {nest_path} not found; skipping nest.yaml sync.", file=sys.stderr)
        return

    with open(nest_path, "r") as f:
        nest_data = yaml.safe_load(f) or {}

    children = nest_data.setdefault("all", {}).setdefault("children", {})
    updated_hosts = []
    ad_rotations = {}  # ad_domain -> {lower_username: (orig_username, password)}

    # Index all host dicts in nest.yaml
    all_host_refs = {}
    for group_name, group_data in children.items():
        if not isinstance(group_data, dict):
            continue
        hosts_map = group_data.get("hosts")
        if isinstance(hosts_map, dict):
            for hname, hinfo in hosts_map.items():
                if hinfo is None:
                    hosts_map[hname] = {}
                    hinfo = hosts_map[hname]
                all_host_refs[hname] = (group_name, hinfo)

    # Apply direct per-host credential updates
    for hname, upd in host_updates.items():
        if not isinstance(upd, dict) or hname not in all_host_refs:
            continue
        group_name, hinfo = all_host_refs[hname]

        user_pwds = upd.get("user_passwords") or {}
        if user_pwds:
            existing_pwds = hinfo.setdefault("user_passwords", {})
            for u, p in user_pwds.items():
                if p:
                    existing_pwds[u] = p

        new_ansible_pw = upd.get("ansible_password")
        if new_ansible_pw:
            hinfo["ansible_password"] = new_ansible_pw

        ad_domain = upd.get("ad_domain")
        if ad_domain and user_pwds:
            hinfo.setdefault("domain", ad_domain)
            dom_map = ad_rotations.setdefault(ad_domain, {})
            for u, p in user_pwds.items():
                if p:
                    dom_map[u.lower()] = (u, p)

        updated_hosts.append(hname)

    # Propagate rotated AD credentials to domain-joined Windows member hosts
    win_hosts = (children.get("windows") or {}).get("hosts") or {}
    for ad_domain, dom_map in ad_rotations.items():
        for hname, hinfo in win_hosts.items():
            if not isinstance(hinfo, dict) or not matches_ad_domain(hinfo, ad_domain):
                continue
            auser = str(hinfo.get("ansible_user", "administrator") or "administrator")
            bare_user = auser.split("\\")[-1].split("@")[0].lower()
            if bare_user in dom_map:
                orig_u, new_pw = dom_map[bare_user]
                hinfo["ansible_password"] = new_pw
                hinfo.setdefault("user_passwords", {})[f"{ad_domain}\\{orig_u}"] = new_pw
                if hname not in updated_hosts:
                    updated_hosts.append(hname)

    if not updated_hosts:
        print("No matching hosts in nest.yaml to update.")
        return

    # Backup before overwriting (both files hold passwords: owner-only)
    if nest_path.stat().st_size > 50:
        write_private(nest_path.with_suffix(".yaml.bak"), nest_path.read_text())

    write_private(nest_path, yaml.dump(nest_data, sort_keys=False, default_flow_style=False))
    print(f"[✓] Updated nest.yaml credentials for {len(updated_hosts)} host(s): {', '.join(updated_hosts)}")


if __name__ == "__main__":
    main()
