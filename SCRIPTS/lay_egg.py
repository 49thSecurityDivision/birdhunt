#!/usr/bin/env python3
"""
=============================================================================
BIRDHUNT - "LAY EGG" INTERACTIVE INVENTORY BUILDER & CONNECTIVITY TESTER
=============================================================================
Guides the operator through creating or updating 'nest.yaml' during CCDC:
  1. Sets global defaults (Linux/Windows usernames, passwords, default ports).
  2. Interactively prompts for hostnames, IPs, operating systems, and credentials.
  3. Supports quick batch paste for rapid Minute-0 ingestion of competition topologies.
  4. Generates a fully formatted, hardened Ansible inventory ('nest.yaml').
  5. Automatically executes 'ansible all -m ping' to verify connectivity in real-time.

Usage:
  ./lay_egg.sh           build or rebuild nest.yaml (keeps all.vars: saved A/N choices, rotation round)
  ./lay_egg.sh --seed    change only the rotation seed stored in nest.yaml (every tool reads it there)
"""

import sys
import os
import re
import shutil
import subprocess
import yaml
from pathlib import Path

# Example seed printed in the public README; never derive real passwords from it.
PUBLISHED_EXAMPLE_SEEDS = {"CCDC2026SecureSeed!"}


# =============================================================================
# TERMINAL I/O HELPERS
# =============================================================================
def has_terminal():
    """True only when a real operator terminal is available (not a pipe or /dev/null)."""
    try:
        with open("/dev/tty", "r"):
            return True
    except OSError:
        return sys.stdin.isatty()


def get_tty_handles():
    if os.path.exists("/dev/tty"):
        try:
            fin = open("/dev/tty", "r")
            fout = open("/dev/tty", "w")
            return fin, fout
        except Exception:
            pass
    return sys.stdin, sys.stdout


def prompt(text, default=""):
    fin, fout = get_tty_handles()
    prompt_str = f"{text} [{default}]: " if default else f"{text}: "
    fout.write(prompt_str)
    fout.flush()
    try:
        line = fin.readline()
        if not line:
            return default
        val = line.strip()
        return val if val else default
    except Exception:
        return default


def prompt_secret(text, default="", default_label="Enter = use default"):
    """Prompt for a secret without echoing it, and never print the default in clear text."""
    import getpass
    _, fout = get_tty_handles()
    prompt_str = f"{text} [{default_label}]: " if default else f"{text}: "
    try:
        val = getpass.getpass(prompt_str, stream=fout)
    except EOFError:
        return default
    except Exception:
        # Input can't be hidden here; still never show the default
        val = prompt(f"{text} (input will be VISIBLE{', ' + default_label if default else ''})")
    val = val.strip()
    return val if val else default


def prompt_int(text, default, low=1, high=65535):
    """Prompt until the operator enters a whole number in range (a typo shouldn't crash the wizard)."""
    while True:
        raw = prompt(text, default=str(default))
        try:
            val = int(raw)
        except ValueError:
            val = None
        if val is not None and low <= val <= high:
            return val
        print_ui(f"[-] Please enter a number from {low} to {high}.")


def load_existing_seed(nest_path):
    """seed_val already stored in nest.yaml, or '' if there is none."""
    try:
        with open(nest_path) as f:
            data = yaml.safe_load(f) or {}
        children = (data.get("all") or {}).get("children") or {}
        for group in ("linux", "windows"):
            val = str(((children.get(group) or {}).get("vars") or {}).get("seed_val") or "").strip()
            if val:
                return val
    except Exception:
        pass
    return ""


def load_existing_all_vars(nest_path):
    """all.vars of the current nest.yaml (saved A/N choices, rotation_round), or {}."""
    try:
        with open(nest_path) as f:
            data = yaml.safe_load(f) or {}
        all_vars = (data.get("all") or {}).get("vars") or {}
        return dict(all_vars) if isinstance(all_vars, dict) else {}
    except Exception:
        return {}


def prompt_seed(existing=""):
    """Ask for the rotation seed: the one secret behind every auto-generated password."""
    print_ui("Every auto-generated password is derived from this seed. Treat it like a password;")
    print_ui("share it only with your team.")
    keep = existing if existing and existing not in PUBLISHED_EXAMPLE_SEEDS else ""
    while True:
        val = prompt_secret("Competition password rotation seed", default=keep,
                            default_label="Enter = keep the current seed")
        if not val:
            print_ui("[-] A seed is required.")
            continue
        if val in PUBLISHED_EXAMPLE_SEEDS:
            print_ui("[!] That is the example seed from the public README - anyone could derive your passwords.")
            if prompt("Use it anyway? [y/N]", default="n").lower() not in ("y", "yes"):
                continue
            return val
        if val != keep and prompt_secret("Re-enter the seed to confirm") != val:
            print_ui("[-] The two entries did not match. Try again.")
            continue
        return val


def detect_classic_sudo():
    """Ubuntu 25.10+ ships sudo-rs, whose password prompt Ansible can't answer; use classic sudo (sudo.ws)."""
    try:
        out = subprocess.run(["sudo", "--version"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return ""
    if "sudo-rs" in out.lower() and os.access("/usr/bin/sudo.ws", os.X_OK):
        return "/usr/bin/sudo.ws"
    return ""


def sudo_accepts(password, sudo_exe=""):
    """True/False: did sudo accept this password for the current account? None: couldn't check."""
    exe = sudo_exe or shutil.which("sudo")
    if not exe:
        return None
    try:
        r = subprocess.run([exe, "-S", "-k", "-p", "", "true"], input=password + "\n",
                           capture_output=True, text=True, timeout=20)
    except Exception:
        return None
    return r.returncode == 0


def prompt_jumpbox_sudo(sudo_exe=""):
    """Ask for the jumpbox sudo password and check it now: a typo would otherwise only show up
    mid-playbook (snipe falls back to an unprivileged scan, guineafowl asks again)."""
    for _ in range(3):
        pw = prompt_secret("Jumpbox local sudo password (optional - used by snipe and guineafowl on the jumpbox)")
        if not pw:
            return ""
        ok = sudo_accepts(pw, sudo_exe)
        if ok is None:
            return pw
        if ok:
            print_ui("    [✓] sudo accepted it.")
            return pw
        print_ui("    [-] sudo rejected that password (or this account can't use sudo). Try again, or press Enter to skip.")
    print_ui("    [!] Skipped. snipe will map the jumpbox without process names, and guineafowl will ask for it.")
    return ""


def write_private(path, text):
    """Write text to path atomically, readable only by the current user (the inventory holds passwords)."""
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


def print_ui(*args, **kwargs):
    _, fout = get_tty_handles()
    end = kwargs.get("end", "\n")
    sep = kwargs.get("sep", " ")
    fout.write(sep.join(str(a) for a in args) + end)
    fout.flush()


# =============================================================================
# INVENTORY RESOLUTION
# =============================================================================
def find_repo_root():
    script_dir = Path(__file__).resolve().parent
    if (script_dir / "nest.yaml").exists() or (script_dir / "playbooks").exists():
        return script_dir
    parent = script_dir.parent
    if (parent / "nest.yaml").exists() or (parent / "playbooks").exists():
        return parent
    cwd = Path.cwd()
    if (cwd / "nest.yaml").exists() or (cwd / "playbooks").exists():
        return cwd
    return parent


# =============================================================================
# WINDOWS DOMAIN & INVENTORY HELPERS
# =============================================================================
def normalize_domain(domain):
    """Normalize domain string; treats 'none'/'local'/'workgroup' as empty."""
    d = (domain or "").strip()
    if d.lower() in ("", "none", "local", "workgroup", "-"):
        return ""
    return d


def format_win_user(username, domain):
    """Format Windows login username with domain if provided."""
    d = normalize_domain(domain)
    u = (username or "").strip()
    if not d or "\\" in u or "@" in u:
        return u
    if "." in d:
        return f"{u}@{d}"
    return f"{d}\\{u}"


def guess_os(hname):
    """Default OS from the hostname's words (dc01, win-web, exchange, sql01), not substrings:
    'ccdc-target', 'loadbalancer' and 'mysql01' are not Windows."""
    windows_words = {"win", "windows", "dc", "pdc", "rodc", "ad", "exchange", "exch", "sql", "mssql", "iis"}
    for tok in re.split(r"[^a-z0-9]+", hname.lower()):
        if tok.rstrip("0123456789") in windows_words or tok.startswith("win"):
            return "windows"
    return "linux"


def build_host_entry(ip, port, user, password, whitelist, domain=""):
    """Build a host dictionary for nest.yaml."""
    entry = {
        "ansible_host": ip,
        "ansible_port": port,
        "ansible_user": user,
        "ansible_password": password,
        "blacklist": [],
        "whitelist": whitelist,
        "user_passwords": {user: password} if password else {},
    }
    if domain:
        entry["domain"] = domain
    return entry


# =============================================================================
# MAIN INVENTORY WIZARD
# =============================================================================
def main():
    if not has_terminal():
        sys.stderr.write("[-] lay_egg needs an interactive terminal. Run ./lay_egg.sh directly in your shell.\n")
        sys.exit(3)

    repo_root = find_repo_root()
    nest_path = repo_root / "nest.yaml"

    print_ui("")
    print_ui("=======================================================================")
    print_ui("       BIRDHUNT - 'LAY EGG' INVENTORY WIZARD (NEST.YAML BUILDER)       ")
    print_ui("=======================================================================")
    print_ui(f"[*] Target Inventory: {nest_path}")
    print_ui("[*] Quickly build your CCDC target list and verify connectivity.")
    print_ui("")

    # --- STEP 1: GLOBAL DEFAULTS ---
    print_ui("--- STEP 1: GLOBAL / TEAM CREDENTIAL DEFAULTS ---")
    print_ui("These will apply to any host unless you specify a custom override.")
    print_ui("")

    linux_user = prompt("Default Linux username", default="root")
    linux_pass = prompt_secret("Default Linux password", default="")
    linux_port = prompt_int("Default Linux SSH port", default=22)

    print_ui("")
    win_domain = normalize_domain(
        prompt("Default Windows domain (e.g. CORP or corp.local - leave blank for local)", default="")
    )
    win_user = prompt("Default Windows username", default="administrator")
    win_pass = prompt_secret("Default Windows password", default="")
    win_port = prompt_int("Default Windows WinRM port", default=5985)

    print_ui("")
    jumpbox_sudo_pass = prompt_jumpbox_sudo(detect_classic_sudo())
    print_ui("")
    seed_val = prompt_seed(load_existing_seed(nest_path))

    # --- STEP 2: HOST ENTRY MODE ---
    print_ui("")
    print_ui("--- STEP 2: ADD TARGET HOSTS ---")
    print_ui("Choose entry method:")
    print_ui("  1) Interactive step-by-step (recommended)")
    print_ui("  2) Batch paste (paste lines from inject sheet: hostname, ip, [os], [password])")
    mode_choice = prompt("Select mode [1/2]", default="1")

    linux_hosts = {}
    windows_hosts = {}

    if mode_choice == "2":
        print_ui("")
        print_ui("Paste your hosts below. Supported formats per line:")
        print_ui("  hostname, ip, os (e.g. 'web01, 192.168.1.10, linux')")
        print_ui("  hostname, ip, os, password (e.g. 'dc01, 192.168.1.20, windows, Secret123')")
        print_ui("  hostname, ip, os, password, whitelist, [domain] (e.g. 'dc01, 192.168.1.20, windows, Secret123, scoreuser, CORP')")
        print_ui("Enter an empty line when finished pasting:")
        print_ui("-----------------------------------------------------------------------")

        fin, _ = get_tty_handles()
        while True:
            line = fin.readline()
            if not line or not line.strip():
                break
            line = line.strip()
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 2 or not parts[0] or not parts[1]:
                continue
            hname = parts[0]
            ip = parts[1]
            os_type = parts[2].lower() if len(parts) > 2 and parts[2] else "linux"
            custom_pwd = parts[3] if len(parts) > 3 and parts[3] else None
            wl_str = parts[4] if len(parts) > 4 and parts[4] else ""
            whitelist = [u.strip() for u in wl_str.replace(":", ",").split(",") if u.strip()]
            custom_domain = normalize_domain(parts[5]) if len(parts) > 5 and parts[5] else win_domain

            if "win" in os_type:
                h_pwd = custom_pwd if custom_pwd else win_pass
                h_port = win_port
                eff_user = format_win_user(win_user, custom_domain)
                windows_hosts[hname] = build_host_entry(
                    ip, h_port, eff_user, h_pwd, whitelist, domain=custom_domain
                )
                dom_label = custom_domain if custom_domain else "local"
                print_ui(f"  [+] Added Windows host: {hname} ({ip}:{h_port}) | Domain: {dom_label} | User: {eff_user}")
            else:
                h_pwd = custom_pwd if custom_pwd else linux_pass
                h_port = linux_port
                linux_hosts[hname] = build_host_entry(ip, h_port, linux_user, h_pwd, whitelist)
                print_ui(f"  [+] Added Linux host: {hname} ({ip}:{h_port})")

    # Step-by-step interactive entry
    if not linux_hosts and not windows_hosts or mode_choice != "2":
        print_ui("")
        print_ui("Adding hosts interactively. Press Enter with an empty hostname when done.")
        while True:
            print_ui("-----------------------------------------------------------------------")
            hname = prompt("Hostname (e.g. web01, db01, dc01 - or empty to finish)")
            if not hname:
                if linux_hosts or windows_hosts:
                    break
                confirm_exit = prompt("No hosts added yet. Stop adding hosts? [y/N]", default="n")
                if confirm_exit.lower() in ("y", "yes"):
                    break
                continue

            ip = prompt(f"IP address for {hname}")
            if not ip:
                print_ui("[-] Error: IP address cannot be empty.")
                continue

            # Detect default OS based on name convention or prompt
            default_os = guess_os(hname)
            os_type = prompt(f"Operating System for {hname} (l=Linux, w=Windows)", default=default_os[0])
            is_win = os_type.lower().startswith("w")

            if is_win:
                h_port = prompt_int(f"WinRM port for {hname}", default=win_port)
                dom_default = win_domain if win_domain else "none"
                h_domain = normalize_domain(
                    prompt(f"Domain for {hname} (e.g. CORP or corp.local, or 'none' for local)", default=dom_default)
                )
                h_user = prompt(f"Username for {hname}", default=win_user)
                eff_user = format_win_user(h_user, h_domain)
                h_pwd = prompt_secret(f"Password for {hname}", default=win_pass)
                wl_input = prompt(f"Whitelisted / scored accounts for {hname} (comma-separated)", default=h_user)
                whitelist = [u.strip() for u in wl_input.split(",") if u.strip()]

                windows_hosts[hname] = build_host_entry(
                    ip, h_port, eff_user, h_pwd, whitelist, domain=h_domain
                )
                dom_label = h_domain if h_domain else "local"
                print_ui(f"[✓] Added Windows host '{hname}' ({ip}:{h_port}) | Domain: {dom_label} | User: {eff_user}")
            else:
                h_port = prompt_int(f"SSH port for {hname}", default=linux_port)
                h_user = prompt(f"Username for {hname}", default=linux_user)
                h_pwd = prompt_secret(f"Password for {hname}", default=linux_pass)
                wl_input = prompt(f"Whitelisted / scored accounts for {hname} (comma-separated)", default=f"{h_user}, serveradmin")
                whitelist = [u.strip() for u in wl_input.split(",") if u.strip()]

                linux_hosts[hname] = build_host_entry(ip, h_port, linux_user if not h_user else h_user, h_pwd, whitelist)
                print_ui(f"[✓] Added Linux host '{hname}' ({ip}:{h_port})")

            add_more = prompt("Add another host? [Y/n]", default="y")
            if add_more.lower() in ("n", "no"):
                break

    # --- STEP 3: REVIEW & WRITE INVENTORY ---
    print_ui("")
    print_ui("=======================================================================")
    print_ui("                      INVENTORY CONFIGURATION REVIEW                   ")
    print_ui("=======================================================================")
    print_ui(f"Linux Hosts ({len(linux_hosts)}):")
    for hn, info in linux_hosts.items():
        print_ui(f"  • {hn:16} | IP: {info['ansible_host']}:{info['ansible_port']:<5} | User: {info.get('ansible_user', linux_user)} | Whitelist: {info['whitelist']}")
    print_ui(f"Windows Hosts ({len(windows_hosts)}):")
    for hn, info in windows_hosts.items():
        dom_label = info.get("domain") or "local"
        print_ui(f"  • {hn:16} | IP: {info['ansible_host']}:{info['ansible_port']:<5} | Domain: {dom_label:12} | User: {info.get('ansible_user', win_user)} | Whitelist: {info['whitelist']}")
    print_ui("Seed: (hidden)")
    print_ui("=======================================================================")

    save_confirm = prompt("Write this configuration to nest.yaml? [Y/n]", default="y")
    if save_confirm.lower() not in ("y", "yes", ""):
        print_ui("[-] Aborted. nest.yaml was not modified.")
        sys.exit(0)

    existing_all_vars = load_existing_all_vars(nest_path)
    jumpbox_become_exe = detect_classic_sudo()
    if jumpbox_become_exe:
        print_ui(f"[*] This jumpbox uses sudo-rs; Ansible will use {jumpbox_become_exe} for local become.")

    # Build final nest.yaml dictionary
    win_vars = {
        "ansible_user": format_win_user(win_user, win_domain),
        "ansible_password": win_pass,
        "ansible_connection": "winrm",
        "ansible_winrm_server_cert_validation": "ignore",
        "ansible_winrm_transport": "ntlm",
        "seed_val": seed_val,
    }
    if win_domain:
        win_vars["domain"] = win_domain

    nest_data = {
        "all": {
            # Keep the saved A/N choices (scoring accounts stay "never") and the rotation round
            **({"vars": existing_all_vars} if existing_all_vars else {}),
            "children": {
                "windows": {
                    "hosts": windows_hosts,
                    "vars": win_vars,
                },
                "linux": {
                    "hosts": linux_hosts,
                    "vars": {
                        "ansible_user": linux_user,
                        "ansible_password": linux_pass,
                        "ansible_connection": "ssh",
                        "ansible_become": True,
                        "ansible_become_method": "sudo",
                        "ansible_become_password": "{{ ansible_password }}",
                        "seed_val": seed_val,
                    },
                },
                "jumpbox": {
                    "hosts": {
                        "localhost": {
                            "ansible_connection": "local",
                            "ansible_python_interpreter": "{{ ansible_playbook_python }}",
                            **(
                                {"ansible_become_password": jumpbox_sudo_pass}
                                if jumpbox_sudo_pass
                                else {}
                            ),
                            **(
                                {"ansible_become_exe": jumpbox_become_exe}
                                if jumpbox_become_exe
                                else {}
                            ),
                        }
                    }
                },
            }
        }
    }

    # Backup old nest.yaml if it exists and has content (both files hold passwords: owner-only)
    if nest_path.exists() and nest_path.stat().st_size > 50:
        backup_path = nest_path.with_suffix(".yaml.bak")
        try:
            write_private(backup_path, nest_path.read_text())
            print_ui(f"[+] Saved previous inventory backup to {backup_path}")
        except OSError as e:
            print_ui(f"[!] Could not back up the previous inventory ({e}); continuing.")

    write_private(nest_path, yaml.dump(nest_data, sort_keys=False, default_flow_style=False))

    print_ui(f"[✓] Successfully generated and saved {nest_path}!")

    # --- STEP 4: VERIFY CONNECTIVITY (ACTUAL PING) ---
    print_ui("")
    total_hosts = len(linux_hosts) + len(windows_hosts)
    if total_hosts == 0:
        print_ui("[!] No remote hosts configured. Skipping connectivity ping.")
        return

    run_ping = prompt(f"Execute connectivity check now across {total_hosts} hosts? [Y/n]", default="y")
    if run_ping.lower() in ("y", "yes", ""):
        print_ui("")
        print_ui("=======================================================================")
        print_ui("              EXECUTING ANSIBLE CONNECTIVITY PING                      ")
        print_ui("=======================================================================")
        try:
            if linux_hosts:
                print_ui("[*] Pinging Linux & Jumpbox hosts (ansible linux,jumpbox -m ping)...")
                subprocess.run(["ansible", "linux,jumpbox", "-m", "ping"], cwd=str(repo_root))
            if windows_hosts:
                print_ui("")
                print_ui("[*] Pinging Windows hosts (ansible windows -m ansible.windows.win_ping)...")
                subprocess.run(["ansible", "windows", "-m", "ansible.windows.win_ping"], cwd=str(repo_root))
        except Exception as e:
            print_ui(f"[-] Error running ansible ping: {e}")

        print_ui("")
        print_ui("=======================================================================")
        print_ui("                       CONNECTIVITY SUMMARY                            ")
        print_ui("=======================================================================")
        print_ui("[✓] Green (SUCCESS): Host is reachable and credentials are valid.")
        print_ui("[!] Red (UNREACHABLE / AUTH FAILED):")
        print_ui("    • Linux: Verify SSH port, firewall, and root/sudo password.")
        print_ui("    • Windows: Verify WinRM port 5985 is open and Administrator password.")
        print_ui("    • Re-run './lay_egg.sh' anytime to adjust hosts, or edit 'nest.yaml'.")
        print_ui("=======================================================================")


def change_seed():
    """./lay_egg.sh --seed: replace only seed_val in nest.yaml, for every group that has one."""
    if not has_terminal():
        sys.stderr.write("[-] lay_egg needs an interactive terminal. Run ./lay_egg.sh --seed directly in your shell.\n")
        sys.exit(3)
    nest_path = find_repo_root() / "nest.yaml"
    try:
        with open(nest_path) as f:
            data = yaml.safe_load(f) or {}
    except OSError:
        data = {}
    children = (data.get("all") or {}).get("children") if isinstance(data.get("all"), dict) else None
    groups = [g for g in ("linux", "windows") if isinstance(children, dict) and g in children]
    if not groups:
        print_ui(f"[-] {nest_path} has no linux or windows hosts yet. Run ./lay_egg.sh to build it first.")
        sys.exit(1)

    print_ui("")
    print_ui("[*] Changing the rotation seed stored in nest.yaml. The Egg Candler, turkey and quail all read it there.")
    current = load_existing_seed(nest_path)
    seed_val = prompt_seed(current)
    if seed_val == current:
        print_ui("[=] Seed unchanged.")
        return
    for g in groups:
        grp = children[g] if isinstance(children[g], dict) else {}
        children[g] = grp
        if not isinstance(grp.get("vars"), dict):
            grp["vars"] = {}
        grp["vars"]["seed_val"] = seed_val
    write_private(nest_path, yaml.dump(data, sort_keys=False, default_flow_style=False))
    print_ui(f"[✓] Seed updated in {nest_path}.")
    print_ui("    Move every password to the new seed now:")
    print_ui("        ./egg_candler.sh")
    print_ui("        ansible-playbook playbooks/turkey.yml")


USAGE = """usage: ./lay_egg.sh [--seed]
  (no option)  build or rebuild nest.yaml
  --seed       change only the rotation seed stored in nest.yaml
"""

if __name__ == "__main__":
    cli = sys.argv[1:]
    if not cli:
        main()
    elif cli == ["--seed"]:
        change_seed()
    elif cli[0] in ("-h", "--help"):
        sys.stdout.write(USAGE)
    else:
        sys.stderr.write(f"[-] Unknown option: {' '.join(cli)}\n{USAGE}")
        sys.exit(2)
