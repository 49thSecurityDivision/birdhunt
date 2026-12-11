#!/usr/bin/env python3
"""
=============================================================================
BIRDHUNT - "EGG CANDLER" INTERACTIVE LINUX AUDITOR & CREDENTIAL MANAGER
=============================================================================
Performs deep live security auditing of /etc/passwd and /etc/shadow over SSH:
  1. Detects and relocates unshadowed passwords from /etc/passwd to /etc/shadow.
  2. Detects rogue root UID 0 accounts (backdoors) and root GID 0 members
     (stock accounts such as operator / sync / shutdown / halt are only noted).
  3. Detects duplicate UIDs and accounts with active passwords but invalid shells.
  4. Asks the operator once per account (Method 2), remembering A / N for every host:
       r: Rotate this time (type a password, or Enter to auto-generate)
       A: Always rotate, every host (auto-generated, no more prompts)
       h: Always rotate on this host (auto-generated)
       i: Ignore / leave untouched
       N: Never rotate, every host (scoring accounts)
       X: Never rotate on this host
       l: Lock the account (password locked, account expired, no login shell)
       d: Delete the account (regular accounts only: UID 1000+, home not / or /root)
     Accounts on the host's whitelist in nest.yaml are never rotated or prompted.
  5. Skips any account whose password is already the one it would set, so a re-run
     reports "unchanged" instead of rewriting /etc/shadow.
  6. Updates nest.yaml with user_passwords, blacklist, whitelist and ansible_password,
     then prints every credential it manages in one block, ready for team chat.

Usage:
  ./egg_candler.sh                       audit and rotate every Linux host in nest.yaml
  ./egg_candler.sh --limit web01,db01    only these hosts ('!host' skips one)
  ./egg_candler.sh --check               show what would change; change nothing
  ./egg_candler.sh --new-round           new rotation round: every auto-generated password changes
  ./egg_candler.sh -i other.yaml         use another inventory file

Auto-generated passwords: SHA256(user + host + seed)[:20] + "B@LL5", where seed is
seed_val from nest.yaml (plus "#<round>" once --new-round has been used).
"""

import argparse
import base64
import fnmatch
import hashlib
import os
import re
import secrets
import shlex
import string
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml
from paramiko import AutoAddPolicy, SSHClient

days_since_epoch = (datetime.now(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)).days
SUDO_PASSWORD_PROMPT = b"SUDO_PASSWORD_PROMPT:"
# Example seed printed in the public README; never derive real passwords from it.
PUBLISHED_EXAMPLE_SEEDS = {"CCDC2026SecureSeed!"}
PASSWORD_SUFFIX = "B@LL5"
# Stock accounts whose primary group is root on Red Hat-family and Alpine systems.
STOCK_ROOT_GROUP_ACCOUNTS = {"operator", "sync", "shutdown", "halt"}
# Accounts below this UID belong to the OS: they can be locked but never deleted.
FIRST_REGULAR_UID = 1000
PROTECTED_HOMES = {"", "/", "/root"}

SEED = ""          # rotation seed (seed_val in nest.yaml)
SEED_TYPED = False  # True when the operator typed it because nest.yaml had none
ROUND = 0          # rotation_round in nest.yaml; mixed into the seed when above 0


class InputClosed(Exception):
    """The operator's terminal closed (Ctrl-D / EOF) in the middle of the audit."""


class SeedMismatch(Exception):
    """$SEED_VAL disagrees with the seed stored in nest.yaml."""


# =============================================================================
# TERMINAL I/O HELPERS (Compatible with direct CLI and Ansible execution)
# =============================================================================
def get_tty_handles():
    """Retrieve terminal handles, allowing interactive prompts even inside Ansible."""
    if os.path.exists("/dev/tty"):
        try:
            fin = open("/dev/tty", "r")
            fout = open("/dev/tty", "w")
            return fin, fout
        except Exception:
            pass
    return sys.stdin, sys.stdout


def has_terminal():
    """True only when a real operator terminal is available (not a pipe or /dev/null)."""
    try:
        with open("/dev/tty", "r"):
            return True
    except OSError:
        return sys.stdin.isatty()


def tty_prompt(prompt_text, default=""):
    """Prompt the operator on their active terminal. Empty answer -> default; EOF -> InputClosed."""
    fin, fout = get_tty_handles()
    fout.write(prompt_text)
    fout.flush()
    try:
        line = fin.readline()
    except OSError:
        raise InputClosed()
    if line == "":
        raise InputClosed()
    line = line.strip()
    return line if line else default


def tty_print(*args, **kwargs):
    """Print directly to the operator's active terminal."""
    _, fout = get_tty_handles()
    end = kwargs.get("end", "\n")
    sep = kwargs.get("sep", " ")
    text = sep.join(str(a) for a in args) + end
    fout.write(text)
    fout.flush()


def ask_choice(prompt_text, allowed):
    """Ask until the answer is one of `allowed` (case-sensitive: A and a differ)."""
    while True:
        answer = tty_prompt(prompt_text)
        if answer in allowed:
            return answer
        tty_print(f"    Please answer one of: {', '.join(allowed)}")


# =============================================================================
# PASSWORD GENERATION, HASHING & VERIFICATION
# =============================================================================
def hash_shadow_password(password):
    """Generate SHA-512 crypt hash for /etc/shadow ($6$...)."""
    try:
        from passlib.hash import sha512_crypt
        return sha512_crypt.using(rounds=5000).hash(password)
    except ImportError:
        pass

    try:
        salt = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(8))
        # Password goes in on stdin so it never shows up in the process list
        res = subprocess.run(["openssl", "passwd", "-6", "-salt", salt, "-stdin"],
                             input=password + "\n", capture_output=True, text=True)
        if res.returncode == 0 and res.stdout.strip().startswith("$6$"):
            return res.stdout.strip()
    except Exception:
        pass

    try:
        import crypt
        res = crypt.crypt(password, crypt.mksalt(crypt.METHOD_SHA512))
        if res.startswith("$6$"):
            return res
    except Exception:
        pass

    raise RuntimeError("Unable to generate SHA-512 crypt hash: passlib, openssl, and crypt were unavailable.")


def password_matches(password, current_hash):
    """True if `current_hash` (from /etc/shadow) already is `password`.

    False when it differs or can't be checked (unknown scheme such as yescrypt): the account
    is then rotated, which is always safe.
    """
    if not current_hash or current_hash[0] in "!*" or not current_hash.startswith("$"):
        return False
    schemes = {"$6$": ("sha512_crypt", "-6"), "$5$": ("sha256_crypt", "-5"), "$1$": ("md5_crypt", "-1")}
    prefix = current_hash[:3]
    if prefix not in schemes:
        return False
    passlib_name, openssl_flag = schemes[prefix]
    try:
        import passlib.hash
        return bool(getattr(passlib.hash, passlib_name).verify(password, current_hash))
    except ImportError:
        pass
    except Exception:
        return False
    # openssl fallback: $id$salt$hash (custom "rounds=" can't be reproduced this way)
    parts = current_hash.split("$")
    if len(parts) != 4 or parts[2].startswith("rounds="):
        return False
    try:
        res = subprocess.run(["openssl", "passwd", openssl_flag, "-salt", parts[2], "-stdin"],
                             input=password + "\n", capture_output=True, text=True, timeout=10)
        return res.returncode == 0 and res.stdout.strip() == current_hash
    except Exception:
        return False


def effective_seed(seed, rnd):
    """The string passwords are derived from: the seed, plus '#<round>' from round 1 on."""
    return seed if rnd <= 0 else f"{seed}#{rnd}"


def ask_seed():
    """Ask for the seed when nest.yaml has none (it is saved there so every tool uses it)."""
    import getpass
    _, fout = get_tty_handles()
    while True:
        try:
            val = getpass.getpass("Rotation seed (seed_val) for auto-generated passwords: ", stream=fout).strip()
        except EOFError:
            raise InputClosed()
        if val:
            return val
        tty_print("    A seed is required to auto-generate passwords.")


def derive_password(username, host):
    """Deterministic password: SHA256(user + host + seed)[:20] + suffix."""
    global SEED, SEED_TYPED
    if not SEED:
        SEED = ask_seed()
        SEED_TYPED = True
    derived = hashlib.sha256(f"{username}{host}{effective_seed(SEED, ROUND)}".encode()).hexdigest()[:20]
    return f"{derived}{PASSWORD_SUFFIX}"


def choose_password(username, host, ask_manual):
    """`ask_manual` (choice r): offer to type a password. Otherwise auto-generate silently."""
    if ask_manual:
        typed = tty_prompt(f"    Password for '{username}' on {host} [Enter = auto-generate]: ")
        if typed:
            return typed
    return derive_password(username, host)


# =============================================================================
# SEED, ROUND & POLICY STORED IN NEST.YAML
# =============================================================================
def stored_seed(raw_config):
    """seed_val from nest.yaml group vars ('' if none)."""
    raw_config = raw_config or {}
    children = ((raw_config.get("all") or {}).get("children") or {}) if isinstance(raw_config.get("all"), dict) else {}
    for group in ("linux", "windows"):
        val = str(((children.get(group) or {}).get("vars") or {}).get("seed_val") or "").strip()
        if val:
            return val
    return str(raw_config.get("seed_val") or "").strip()


def resolve_seed(raw_config):
    """One seed source: nest.yaml. $SEED_VAL only fills in when nest.yaml has none."""
    nest = stored_seed(raw_config)
    env = ""
    for key in ("SEED_VAL", "seed_val"):
        env = os.environ.get(key, "").strip()
        if env:
            break
    if nest:
        if env and env != nest:
            raise SeedMismatch(
                "The seed given in $SEED_VAL / -e seed_val differs from the seed stored in nest.yaml.\n"
                "    Every tool must use the same seed, or Linux and Windows end up on different passwords.\n"
                "    Drop the override (the seed comes from nest.yaml), or change it for everyone: ./lay_egg.sh --seed"
            )
        return nest, "nest.yaml"
    if env:
        return env, "$SEED_VAL"
    return "", ""


def remember_seed(raw_config, seed):
    """Store a typed seed in nest.yaml (linux and windows group vars), like lay_egg does."""
    if not isinstance(raw_config.get("all"), dict):
        raw_config["seed_val"] = seed
        return
    children = raw_config["all"].setdefault("children", {}) or {}
    raw_config["all"]["children"] = children
    for group in ("linux", "windows"):
        if group in children:
            grp = children[group] if isinstance(children[group], dict) else {}
            children[group] = grp
            if not isinstance(grp.get("vars"), dict):
                grp["vars"] = {}
            grp["vars"]["seed_val"] = seed


def load_round(raw_config):
    """rotation_round from nest.yaml (all.vars), 0 when unset."""
    if isinstance(raw_config.get("all"), dict):
        val = (raw_config["all"].get("vars") or {}).get("rotation_round")
    else:
        val = raw_config.get("rotation_round")
    try:
        return max(int(val or 0), 0)
    except (TypeError, ValueError):
        return 0


def store_round(raw_config, rnd):
    if isinstance(raw_config.get("all"), dict):
        all_group = raw_config["all"]
        if not isinstance(all_group.get("vars"), dict):
            all_group["vars"] = {}
        all_group["vars"]["rotation_round"] = rnd
    else:
        raw_config["rotation_round"] = rnd


def load_global_policy(raw_config):
    """Per-user audit choices (A / N). Stored under all.vars so Ansible doesn't read them as a group."""
    all_group = raw_config.get("all") if isinstance(raw_config.get("all"), dict) else {}
    policy = dict(raw_config.get("global_policy") or {})          # older files kept it at the top level
    policy.update((all_group.get("vars") or {}).get("birdhunt_global_policy") or {})
    return policy


def save_inventory(inv_path, raw_config, global_policy):
    """Write the inventory atomically and readable only by the operator (it holds every password)."""
    if SEED_TYPED and SEED:
        remember_seed(raw_config, SEED)
    if isinstance(raw_config.get("all"), dict):
        # Top-level keys of an Ansible YAML inventory are groups ("Skipping key ... in group
        # (global_policy)" warnings), so keep the policy as a variable under all.vars instead
        raw_config.pop("global_policy", None)
        all_group = raw_config["all"]
        if not isinstance(all_group.get("vars"), dict):
            all_group["vars"] = {}
        all_group["vars"]["birdhunt_global_policy"] = global_policy
    else:
        raw_config["global_policy"] = global_policy
    path = Path(inv_path)
    tmp_path = Path(str(inv_path) + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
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
        yaml.dump(raw_config, f, sort_keys=False, default_flow_style=False)
    os.replace(tmp_path, inv_path)


# =============================================================================
# INVENTORY DISCOVERY & MANAGEMENT
# =============================================================================
def find_inventory_file(explicit=None):
    """Locate nest.yaml or fallback to inventory.yaml."""
    if explicit:
        return Path(explicit)

    script_dir = Path(__file__).resolve().parent
    base_dir = script_dir.parent
    candidates = [
        Path("nest.yaml"),
        Path("nest.yml"),
        base_dir / "nest.yaml",
        Path("inventory.yaml"),
        Path("inventory.yml"),
        base_dir / "inventory.yaml",
    ]
    for c in candidates:
        if c.exists():
            return c
    return None


def load_inventory(explicit=None, allow_setup=True):
    """Load target configuration from nest.yaml or prompt interactively to initialize."""
    inv_path = find_inventory_file(explicit)

    if inv_path is None or not inv_path.exists():
        if explicit or not allow_setup:
            raise FileNotFoundError(f"Inventory not found: {explicit or 'nest.yaml'} (build it with ./lay_egg.sh)")
        tty_print("===================================================================")
        tty_print("       BIRDHUNT - EGG CANDLER INITIAL SETUP                        ")
        tty_print("===================================================================")
        login_username = tty_prompt("Enter username used for login [root]: ") or "root"
        login_password = tty_prompt(f"Enter password for user '{login_username}': ")
        targets_list = tty_prompt("Enter targets as ip:port separated by commas (e.g. 192.168.1.10:22,192.168.1.11:22): ")
        targets = []
        for t in targets_list.split(","):
            t = t.strip()
            if not t:
                continue
            parts = t.split(":")
            ip = parts[0].strip()
            port = int(parts[1].strip()) if len(parts) > 1 else 22
            targets.append({"ip": ip, "port": port})

        nest_data = {
            "all": {
                "children": {
                    "linux": {
                        "hosts": {},
                        "vars": {
                            "ansible_user": login_username,
                            "ansible_password": login_password,
                            "ansible_connection": "ssh",
                            "ansible_become": True,
                            "ansible_become_method": "sudo",
                        },
                    }
                }
            }
        }
        for t in targets:
            hname = t["ip"].replace(".", "_")
            nest_data["all"]["children"]["linux"]["hosts"][hname] = {
                "ansible_host": t["ip"],
                "ansible_port": t["port"],
                "ansible_password": login_password,
                "blacklist": [],
                "whitelist": [],
                "user_passwords": {login_username: login_password},
            }
        inv_path = Path("nest.yaml")
        save_inventory(inv_path, nest_data, {})
        tty_print(f"[+] Initialized new inventory at {inv_path}")

    with open(inv_path, "r") as f:
        raw_data = yaml.safe_load(f) or {}

    # Check if standard Ansible nest.yaml format
    if "all" in raw_data or "linux" in raw_data:
        linux_group = (raw_data.get("all") or {}).get("children", {}).get("linux", {})
        if not linux_group:
            linux_group = raw_data.get("linux", {})
        linux_group = linux_group or {}
        group_vars = linux_group.get("vars") or {}
        hosts_dict = linux_group.get("hosts") or {}

        targets = []
        for hname, hinfo in hosts_dict.items():
            if hinfo is None:
                hinfo = {}
                hosts_dict[hname] = hinfo
            ip = hinfo.get("ansible_host", hname)
            port = int(hinfo.get("ansible_port", 22))
            login_user = hinfo.get("ansible_user", group_vars.get("ansible_user", "root"))
            login_pwd = hinfo.get("ansible_password", group_vars.get("ansible_password", ""))
            whitelist = set(hinfo.get("whitelist") or []) | set(group_vars.get("whitelist") or [])
            targets.append({
                "hostname": hname,
                "ip": ip,
                "port": port,
                "login_user": login_user,
                "login_password": login_pwd,
                "whitelist": whitelist,
                "host_ref": hinfo,
            })
        return inv_path, raw_data, targets, "nest"

    # Legacy inventory.yaml format fallback
    targets = []
    login_user = raw_data.get("login", "root")
    for t in raw_data.get("targets", []):
        ip = t["ip"]
        port = int(t.get("port", 22))
        login_pwd = raw_data.get("inventory", {}).get(ip, {}).get(login_user, {}).get("password", "")
        targets.append({
            "hostname": ip,
            "ip": ip,
            "port": port,
            "login_user": login_user,
            "login_password": login_pwd,
            "whitelist": set(),
            "host_ref": raw_data.get("inventory", {}).get(ip, {}),
        })
    return inv_path, raw_data, targets, "legacy"


def apply_limit(targets, spec, strict):
    """Keep the targets an Ansible-style host list names: 'a,b' or 'a:b', wildcards, '!skip',
    and 'all' / 'linux' for every host. Matches inventory names or IPs.

    strict (an operator's --limit): a name that matches no Linux host is an error.
    Not strict ($LIMIT_HOSTS from quail): names of other groups' hosts are ignored.
    """
    tokens = [t.strip().lstrip("&") for t in re.split(r"[,:]", spec or "") if t.strip()]
    if not tokens:
        return targets
    include = [t for t in tokens if not t.startswith("!")]
    exclude = [t[1:] for t in tokens if t.startswith("!") and len(t) > 1]

    def hits(target, pattern):
        return fnmatch.fnmatchcase(target["hostname"], pattern) or fnmatch.fnmatchcase(str(target["ip"]), pattern)

    if strict:
        unknown = [p for p in include + exclude
                   if p not in ("all", "linux") and not any(hits(t, p) for t in targets)]
        if unknown:
            known = ", ".join(t["hostname"] for t in targets) or "(none)"
            raise ValueError(f"--limit names no Linux host in the inventory: {', '.join(unknown)}\n"
                             f"    Linux hosts: {known}")
    if include and not any(p in ("all", "linux") for p in include):
        targets = [t for t in targets if any(hits(t, p) for p in include)]
    if exclude:
        targets = [t for t in targets if not any(hits(t, p) for p in exclude)]
    return targets


# =============================================================================
# SSH EXECUTION HELPERS (With Per-Command Timeout & Exit Status Verification)
# =============================================================================
def run_ssh_command(client, command, handle_buffer=None, timeout=15):
    """Execute SSH command with strict timeout; returns (rc, stdout_bytes, stderr_bytes)."""
    use_pty = handle_buffer is not None
    stdin, stdout, stderr = client.exec_command(command, get_pty=use_pty, timeout=timeout)
    buffer = b""
    err_buf = b""
    channel = stdout.channel
    channel.settimeout(timeout)
    start_time = time.time()

    while not channel.exit_status_ready():
        if time.time() - start_time > timeout:
            raise TimeoutError(f"Command execution timed out after {timeout} seconds: '{command[:40]}'")
        if channel.recv_ready():
            buffer += channel.recv(4096)
            if handle_buffer is not None:
                buffer = handle_buffer(buffer, stdin, stdout, stderr, client)
        if channel.recv_stderr_ready():
            err_buf += channel.recv_stderr(4096)
        time.sleep(0.05)

    while channel.recv_ready():
        buffer += channel.recv(4096)
    while channel.recv_stderr_ready():
        err_buf += channel.recv_stderr(4096)
    rc = channel.recv_exit_status()
    return rc, buffer, err_buf


def gen_place_sudo_password(password):
    def place_sudo_password(buffer, stdin, stdout, stderr, client):
        if SUDO_PASSWORD_PROMPT in buffer:
            stdin.write(password.encode() if isinstance(password, str) else password)
            stdin.write(b"\n")
            stdin.flush()
            buffer = buffer.replace(SUDO_PASSWORD_PROMPT, b"<Password Prompt>")
        return buffer
    return place_sudo_password


def sh_c(script):
    """Wrap a shell snippet as ONE safely quoted `sh -c` argument.

    Never hand-write sh -c '...' around values that shlex.quote() already wrapped in single
    quotes: the quotes cancel out, the outer shell expands the $ fields of a SHA-512 hash,
    and usermod stores a corrupted hash that locks the account out.
    """
    return "sh -c " + shlex.quote(script)


def build_rotate_cmd(username, new_hash, new_pw):
    """Command that sets a password: usermod -p <hash>, else chpasswd, else pw (BSD)."""
    q_user, q_hash, q_pw = shlex.quote(username), shlex.quote(new_hash), shlex.quote(new_pw)
    return sh_c(
        f"if command -v usermod >/dev/null 2>&1; then usermod -p {q_hash} {q_user}; "
        f"elif command -v chpasswd >/dev/null 2>&1; then printf '%s:%s\\n' {q_user} {q_pw} | chpasswd; "
        f"elif command -v pw >/dev/null 2>&1; then printf '%s\\n' {q_pw} | pw usermod {q_user} -h 0; "
        f"else exit 127; fi"
    )


def build_lock_cmd(username):
    """Lock an account without deleting it: password locked, account expired, no login shell."""
    q_user = shlex.quote(username)
    return sh_c(
        "NL=$(command -v nologin 2>/dev/null || ls /usr/sbin/nologin /sbin/nologin 2>/dev/null | head -n 1); "
        "[ -n \"$NL\" ] || NL=/bin/false; "
        f"if command -v usermod >/dev/null 2>&1; then usermod -L -e 1 -s \"$NL\" {q_user}; "
        f"elif command -v pw >/dev/null 2>&1; then pw lock {q_user}; pw usermod {q_user} -s \"$NL\"; "
        f"else passwd -l {q_user}; fi"
    )


def build_delete_cmd(username):
    """Remove the account but keep its home directory (evidence; never touches /root)."""
    q_user = shlex.quote(username)
    return sh_c(
        f"if command -v userdel >/dev/null 2>&1; then userdel {q_user}; "
        f"elif command -v pw >/dev/null 2>&1; then pw userdel {q_user}; "
        f"else deluser {q_user}; fi"
    )


def build_state_cmd(username):
    """Print the account's passwd line, then '---', then its password field from the shadow file."""
    q_user = shlex.quote(username)
    return sh_c(
        f"awk -F: -v u={q_user} '$1==u' /etc/passwd; echo ---; "
        f"if [ -f /etc/shadow ]; then awk -F: -v u={q_user} '$1==u {{print $2}}' /etc/shadow; "
        f"elif [ -f /etc/master.passwd ]; then awk -F: -v u={q_user} '$1==u {{print $2}}' /etc/master.passwd; fi"
    )


def parse_state(output):
    """(exists, login shell, password field) from build_state_cmd's output."""
    text = output.decode(errors="ignore") if isinstance(output, bytes) else str(output)
    text = text.replace("\r", "")
    head, _, tail = text.partition("---")
    passwd_line = head.strip().splitlines()[-1] if head.strip() else ""
    fields = passwd_line.split(":")
    exists = len(fields) >= 7
    shell = fields[6] if exists else ""
    pw_field = tail.strip().splitlines()[0] if tail.strip() else ""
    return exists, shell, pw_field


def is_locked_field(pw_field):
    return pw_field.startswith("!") or pw_field.startswith("*") or "LOCKED" in pw_field


def run_privileged_command(client, command, login_user, password, timeout=15):
    """Run command as root directly or via sudo when logged in as a non-root user."""
    if login_user == "root":
        return run_ssh_command(client, command, handle_buffer=None, timeout=timeout)

    rc, buf, err = run_ssh_command(
        client,
        f"\\sudo -S -p '{SUDO_PASSWORD_PROMPT.decode()}' {command}",
        gen_place_sudo_password(password),
        timeout=timeout,
    )
    lines = buf.split(b"\r\n")
    new_lines = list(filter(lambda a: SUDO_PASSWORD_PROMPT not in a and b"<Password Prompt>" not in a, lines))
    return rc, b"\r\n".join(new_lines), err


def can_delete(uid, home_dir):
    return uid >= FIRST_REGULAR_UID and home_dir not in PROTECTED_HOMES


def plural(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


# =============================================================================
# CREDENTIAL PRINTOUT (copy straight into team chat)
# =============================================================================
def print_credentials(done_hosts):
    """One block with every credential the candler manages on the hosts it finished."""
    blocks = [h for h in done_hosts if h["passwords"]]
    if not blocks:
        return
    tty_print("")
    tty_print("=========================== LINUX CREDENTIALS ===========================")
    for h in blocks:
        changed = h["changed"]
        note = f" - {len(changed)} changed this run" if changed else " - no changes this run"
        tty_print(f"{h['host']} ({h['ip']}){note}")
        login = h.get("login_user") or "root"
        for user in sorted(h["passwords"], key=lambda u: (u != login, u.lower())):
            tty_print(f"  {user:<24} {h['passwords'][user]}")
    tty_print("=========================================================================")
    tty_print("Saved to nest.yaml. Reprint any time: ./peek_nest.sh")


# =============================================================================
# PER-HOST AUDIT
# =============================================================================
def audit_host(target, ctx):
    """Audit one host, ask what to do, apply it. Returns the host's result for the printout."""
    hname = target["hostname"]
    ip = target["ip"]
    port = target["port"]
    login_user = target["login_user"]
    login_pwd = target["login_password"]
    check = ctx["check"]
    global_policy = ctx["global_policy"]
    host_whitelist = set(target.get("whitelist") or set())

    tty_print("-----------------------------------------------------------------------")
    tty_print(f"[*] {'Checking' if check else 'Auditing'} Target: {hname} ({ip}:{port}) as '{login_user}'")
    tty_print("-----------------------------------------------------------------------")

    ssh = SSHClient()
    ssh.load_system_host_keys()
    ssh.set_missing_host_key_policy(AutoAddPolicy())

    try:
        ssh.connect(hostname=ip, port=port, username=login_user, password=login_pwd, timeout=5)
    except Exception as e:
        tty_print(f"[-] ERROR / TIMEOUT connecting to {hname} ({ip}:{port}): {e}")
        tty_print(f"    Skipping {hname} to avoid stalling deployment...")
        ctx["failed_hosts"].append({"host": hname, "ip": ip, "reason": f"Connection failed/timed out: {e}"})
        return None

    try:
        return _audit_connected(ssh, target, ctx, hname, ip, login_user, login_pwd, check, global_policy, host_whitelist)
    finally:
        try:
            ssh.close()
        except Exception:
            pass


def _audit_connected(ssh, target, ctx, hname, ip, login_user, login_pwd, check, global_policy, host_whitelist):
    try:
        _, raw_shells_bytes, _ = run_ssh_command(ssh, "cat /etc/shells | grep -v '#'", timeout=10)
        raw_shells = raw_shells_bytes.decode(errors="ignore").split("\n")
        shells = [a.strip() for a in raw_shells if a.strip()]

        rc_pw, passwd_b64, err_pw = run_ssh_command(ssh, "cat /etc/passwd | base64", timeout=10)
        if rc_pw != 0 or not passwd_b64.strip():
            raise RuntimeError(f"Failed reading /etc/passwd (rc={rc_pw}): {err_pw.decode(errors='ignore').strip()}")
        passwd_raw = base64.b64decode(passwd_b64.strip())

        # FreeBSD uses /etc/master.passwd instead of /etc/shadow
        rc_has_shadow, _, _ = run_privileged_command(ssh, "test -f /etc/shadow", login_user, login_pwd, timeout=10)
        has_shadow = (rc_has_shadow == 0)
        shadow_raw = b""
        if has_shadow:
            rc_sh, shadow_b64, err_sh = run_privileged_command(ssh, "cat /etc/shadow | base64", login_user, login_pwd, timeout=10)
            if rc_sh != 0 or not shadow_b64.strip():
                raise RuntimeError(f"Failed reading /etc/shadow (rc={rc_sh}): {err_sh.decode(errors='ignore').strip()}")
            shadow_raw = base64.b64decode(shadow_b64.strip())
        else:
            tty_print(f"[*] Note: /etc/shadow not present on {hname} (likely BSD/appliance); auditing /etc/passwd.")
    except Exception as e:
        tty_print(f"[-] ERROR / TIMEOUT reading credentials on {hname}: {e}")
        tty_print(f"    Skipping {hname}...")
        ctx["failed_hosts"].append({"host": hname, "ip": ip, "reason": f"Read timeout/error: {e}"})
        return None

    user_entries = []
    for line in passwd_raw.decode(errors="ignore").split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        try:
            uid, gid = int(parts[2]), int(parts[3])
        except ValueError:
            continue
        user_entries.append([parts[0], parts[1], uid, gid, parts[4], parts[5], parts[6]])

    shadow_entries = []
    for line in shadow_raw.decode(errors="ignore").split("\n"):
        line = line.strip()
        if not line:
            continue
        parts = line.split(":")
        if len(parts) < 9:
            parts += [""] * (9 - len(parts))
        shadow_entries.append(parts[:9])
    shadow_map = {sp[0]: sp for sp in shadow_entries}

    # Step 1: Detect unshadowed passwords (relocated with pwconv when changes are applied)
    passwd_password_users = []
    unshadowed_entries = []
    for username, password, uid, gid, comment, home_dir, login_shell in user_entries:
        correct_password = password
        if password == "x":
            if username in shadow_map:
                correct_password = shadow_map[username][1]
        else:
            passwd_password_users.append((username, password))
        unshadowed_entries.append([username, correct_password, uid, gid, comment, home_dir, login_shell])
    for username, _ in passwd_password_users:
        tty_print(f"[!] User '{username}' has a password stored directly in /etc/passwd; it will be moved to /etc/shadow")

    entry_by_name = {e[0]: e for e in unshadowed_entries}
    present_users = set(entry_by_name)

    # Step 2: Audit UID 0 backdoors, root GIDs, duplicate UIDs
    duplicate_uid_users = []
    root_gid_users = []
    root_uid_users = []
    stock_root_group = []
    seen_uids = {}
    for username, _, uid, gid, _, _, _ in user_entries:
        if uid in seen_uids and username not in seen_uids[uid]:
            if uid == 0 and username != "root":
                pass  # reported as a UID 0 backdoor below
            else:
                duplicate_uid_users.append((username, uid))
        seen_uids.setdefault(uid, []).append(username)
        if uid == 0 and username != "root" and username not in root_uid_users:
            root_uid_users.append(username)
        elif gid == 0 and username != "root":
            if username in STOCK_ROOT_GROUP_ACCOUNTS and uid < 100:
                stock_root_group.append(username)
            elif username not in root_gid_users:
                root_gid_users.append(username)

    all_uids = [e[2] for e in user_entries] or [0]
    all_gids = [e[3] for e in user_entries] or [0]
    next_uid = max(max(all_uids) + 1, FIRST_REGULAR_UID)
    next_gid = max(max(all_gids) + 1, FIRST_REGULAR_UID)

    if stock_root_group:
        tty_print(f"[i] Stock accounts in the root group (normal on Red Hat / Alpine, left alone): {', '.join(stock_root_group)}")

    to_lock = []
    to_delete = []
    uid_reassignments = []
    gid_reassignments = []
    would_ask = []

    def already_locked(username):
        pw = entry_by_name[username][1]
        return pw.startswith("!") or pw.startswith("*") or "LOCKED" in pw

    for username in [u for u in root_uid_users if already_locked(u)]:
        tty_print(f"[i] UID 0 account '{username}' is already locked (password disabled); reassign its UID by hand if it must stay.")
    root_uid_users = [u for u in root_uid_users if not already_locked(u)]
    for username in [u for u in root_gid_users if already_locked(u)]:
        tty_print(f"[i] Root-group account '{username}' is already locked (password disabled).")
    root_gid_users = [u for u in root_gid_users if not already_locked(u)]

    for username in root_uid_users:
        tty_print(f"[CRITICAL ALERT] User '{username}' has UID 0 (Acting as root backdoor!)")
        if check:
            would_ask.append(username)
            continue
        choice = ask_choice(f"Select action for UID 0 backdoor '{username}': [r=reassign UID, l=lock, i=ignore]: ", ("r", "l", "i"))
        if choice == "r":
            uid_reassignments.append((username, next_uid))
            tty_print(f"[+] Queued UID reassignment for '{username}' -> {next_uid}")
            next_uid += 1
        elif choice == "l":
            to_lock.append(username)
            tty_print(f"[+] '{username}' will be locked")

    for username in root_gid_users:
        _, _, uid, _, _, home_dir, _ = entry_by_name[username]
        tty_print(f"[WARNING] User '{username}' (UID {uid}) has primary GID 0 (In root group!)")
        if check:
            would_ask.append(username)
            continue
        options = ["r", "l", "i"] + (["d"] if can_delete(uid, home_dir) else [])
        labels = "r=reassign GID, l=lock, i=ignore" + (", d=delete" if "d" in options else "")
        choice = ask_choice(f"Select action for root GID user '{username}': [{labels}]: ", options)
        if choice == "r":
            gid_reassignments.append((username, next_gid))
            tty_print(f"[+] Queued GID reassignment for '{username}' -> {next_gid}")
            next_gid += 1
        elif choice == "l":
            to_lock.append(username)
            tty_print(f"[+] '{username}' will be locked")
        elif choice == "d":
            to_delete.append(username)
            tty_print(f"[+] '{username}' will be deleted (home directory kept)")

    for username, uid in duplicate_uid_users:
        tty_print(f"[!] Warning: User '{username}' has duplicate UID {uid}.")

    # Step 3: Decide per account (Method 2), then compare with the current hash
    password_rotations = {}   # user -> new password (differs from the current one)
    unchanged = {}            # user -> password it already has
    never = []
    auto_count = 0
    for username, password, uid, gid, comment, home_dir, login_shell in unshadowed_entries:
        # Skip accounts that are already locked, disabled, or handled above
        if password.startswith("!") or password.startswith("*") or len(password) == 0:
            continue
        if username in to_lock or username in to_delete:
            continue

        if username in host_whitelist:
            never.append(username)
            continue

        policy = global_policy.get(username, "ask")
        ask_manual = False
        if policy == "ask":
            if check:
                if username not in would_ask:
                    would_ask.append(username)
                continue
            shell_note = "Valid shell" if login_shell in shells else f"NO SHELL ({login_shell})"
            tty_print(f"[?] User: '{username}' (UID: {uid}, Shell: {shell_note})")
            options = ["r", "A", "h", "i", "N", "X", "l"] + (["d"] if can_delete(uid, home_dir) else [])
            labels = ("r=rotate, A=always rotate, h=always for host, i=ignore, N=never rotate, "
                      "X=never for host, l=lock" + (", d=delete" if "d" in options else ""))
            choice = ask_choice(f"    Action for '{username}'? [{labels}]: ", options)
            if choice == "r":
                policy, ask_manual = "rotate", True
            elif choice == "A":
                policy = "always"
                global_policy[username] = "always"
            elif choice == "h":
                policy = "always"
            elif choice == "i":
                policy = "ignore"
            elif choice == "N":
                policy = "never"
                global_policy[username] = "never"
            elif choice == "X":
                policy = "never"
            elif choice == "l":
                to_lock.append(username)
                continue
            elif choice == "d":
                to_delete.append(username)
                continue

        if policy in ("rotate", "always"):
            if not ask_manual:
                auto_count += 1
            if check and not SEED and not has_terminal():
                password_rotations[username] = None   # can't compare without the seed
                continue
            new_pw = choose_password(username, hname, ask_manual)
            if password_matches(new_pw, password):
                unchanged[username] = new_pw
            else:
                password_rotations[username] = new_pw
        elif policy == "never":
            never.append(username)

    nothing_to_do = not (password_rotations or to_lock or to_delete or uid_reassignments
                         or gid_reassignments or passwd_password_users)
    tty_print("")
    plan = (f"[*] Plan for {hname}: rotate {len(password_rotations)}, unchanged {len(unchanged)}, "
            f"lock {len(to_lock)}, delete {len(to_delete)}, never {len(never)}")
    if uid_reassignments or gid_reassignments:
        plan += f", reassign {len(uid_reassignments) + len(gid_reassignments)}"
    if would_ask:
        plan += f", would ask about {len(would_ask)}"
    tty_print(plan)

    if check:
        for label, names in (("would rotate", list(password_rotations)), ("unchanged", list(unchanged)),
                             ("never (whitelist / N)", never), ("would ask about", would_ask)):
            if names:
                tty_print(f"    {label}: {', '.join(names)}")
        return {"host": hname, "ip": ip, "login_user": login_user, "passwords": {}, "changed": [],
                "check": {"rotate": len(password_rotations), "unchanged": len(unchanged), "ask": len(would_ask)}}

    href = target["host_ref"]
    in_nest = ctx["inv_type"] == "nest"

    def sync_passwords(updates):
        nonlocal login_pwd
        if not in_nest:
            return
        href.setdefault("user_passwords", {})
        if href["user_passwords"] is None:
            href["user_passwords"] = {}
        for u, p in updates.items():
            href["user_passwords"][u] = p
            if u == login_user:
                href["ansible_password"] = p
                login_pwd = p

    if nothing_to_do:
        tty_print(f"[=] {hname}: nothing to change.")
        sync_passwords(unchanged)
        changed = []
        verified_rotations = {}
        locked_ok, deleted_ok = [], []
    else:
        confirm = tty_prompt(f"Ready to apply changes to {hname}? [y/n, default: y]: ", default="y")
        if confirm.lower() not in ("y", "yes", ""):
            tty_print(f"[-] Skipped {hname} at your request; nothing changed there.")
            return None

        # Create safety backups first
        run_privileged_command(
            ssh,
            "mkdir -p /root/birdhunt_backups && cp -p /etc/passwd /root/birdhunt_backups/passwd.candler.bak && ([ ! -f /etc/shadow ] || cp -p /etc/shadow /root/birdhunt_backups/shadow.candler.bak)",
            login_user,
            login_pwd,
            timeout=10,
        )

        # Relocate unshadowed passwords safely via pwconv if available
        if passwd_password_users and has_shadow:
            run_privileged_command(ssh, "command -v pwconv >/dev/null 2>&1 && pwconv || true", login_user, login_pwd, timeout=10)

        # Reassign rogue UIDs / GIDs
        for u, new_u in uid_reassignments:
            rc_u, _, err_u = run_privileged_command(
                ssh,
                sh_c(f"if command -v usermod >/dev/null 2>&1; then usermod -u {int(new_u)} {shlex.quote(u)}; elif command -v pw >/dev/null 2>&1; then pw usermod {shlex.quote(u)} -u {int(new_u)}; fi"),
                login_user,
                login_pwd,
                timeout=10,
            )
            if rc_u == 0:
                tty_print(f"[✓] Reassigned UID for '{u}' to {new_u} on {hname}")
            else:
                tty_print(f"[-] Failed reassigning UID for '{u}' on {hname}: {err_u.decode(errors='ignore').strip()}")

        for u, new_g in gid_reassignments:
            rc_g, _, err_g = run_privileged_command(
                ssh,
                sh_c(f"if command -v usermod >/dev/null 2>&1; then usermod -g {int(new_g)} {shlex.quote(u)}; elif command -v pw >/dev/null 2>&1; then pw usermod {shlex.quote(u)} -g {int(new_g)}; fi"),
                login_user,
                login_pwd,
                timeout=10,
            )
            if rc_g == 0:
                tty_print(f"[✓] Reassigned GID for '{u}' to {new_g} on {hname}")
            else:
                tty_print(f"[-] Failed reassigning GID for '{u}' on {hname}: {err_g.decode(errors='ignore').strip()}")

        failures = []

        # Lock accounts (before any password change, so sudo still has the password it knows)
        locked_ok = []
        for u in to_lock:
            try:
                rc_l, _, err_l = run_privileged_command(ssh, build_lock_cmd(u), login_user, login_pwd, timeout=10)
                _, out_s, _ = run_privileged_command(ssh, build_state_cmd(u), login_user, login_pwd, timeout=10)
                exists, shell, pw_field = parse_state(out_s)
                if exists and is_locked_field(pw_field):
                    locked_ok.append(u)
                    shell_note = "" if shell.endswith(("nologin", "false")) else f" (login shell still {shell})"
                    tty_print(f"[✓] Locked '{u}' on {hname}: password locked, account expired{shell_note}")
                else:
                    msg = err_l.decode(errors="ignore").strip() or f"password still active (exit code {rc_l})"
                    failures.append(f"lock {u}: {msg}")
                    tty_print(f"[-] FAILED locking '{u}' on {hname}: {msg}")
            except Exception as e:
                failures.append(f"lock {u}: {e}")
                tty_print(f"[-] TIMEOUT/ERROR locking '{u}' on {hname}: {e}")

        # Delete regular accounts (home directory kept); success = the account is gone
        deleted_ok = []
        for u in to_delete:
            try:
                rc_d, _, err_d = run_privileged_command(ssh, build_delete_cmd(u), login_user, login_pwd, timeout=10)
                _, out_s, _ = run_privileged_command(ssh, build_state_cmd(u), login_user, login_pwd, timeout=10)
                exists, _, _ = parse_state(out_s)
                if not exists:
                    deleted_ok.append(u)
                    tty_print(f"[✓] Deleted '{u}' on {hname} (home directory kept)")
                else:
                    msg = err_d.decode(errors="ignore").strip() or f"exit code {rc_d}"
                    failures.append(f"delete {u}: {msg}")
                    tty_print(f"[-] FAILED deleting '{u}' on {hname}: {msg}  (lock it instead: choice l)")
            except Exception as e:
                failures.append(f"delete {u}: {e}")
                tty_print(f"[-] TIMEOUT/ERROR deleting '{u}' on {hname}: {e}")

        # Rotate passwords safely via usermod -p (preserves SELinux context) with chpasswd/pw fallback
        verified_rotations = {}
        for u, new_pw in password_rotations.items():
            rotate_cmd = build_rotate_cmd(u, hash_shadow_password(new_pw), new_pw)
            try:
                rc_r, _, err_r = run_privileged_command(ssh, rotate_cmd, login_user, login_pwd, timeout=10)
                if rc_r == 0:
                    verified_rotations[u] = new_pw
                    # Record it at once: sudo needs the login user's new password from here on,
                    # and an interrupted run must not lose a password that was already changed
                    sync_passwords({u: new_pw})
                else:
                    msg = err_r.decode(errors="ignore").strip() or f"exit code {rc_r}"
                    failures.append(f"{u}: {msg}")
                    tty_print(f"[-] FAILED rotating '{u}' on {hname}: {msg}")
            except Exception as e:
                failures.append(f"{u}: {e}")
                tty_print(f"[-] TIMEOUT/ERROR rotating '{u}' on {hname}: {e}")

        if failures:
            ctx["failed_hosts"].append({"host": hname, "ip": ip, "reason": "; ".join(failures)})

        sync_passwords(unchanged)
        sync_passwords(verified_rotations)
        changed = list(verified_rotations)
        tty_print(f"[*] {hname}: rotated {len(verified_rotations)}, unchanged {len(unchanged)}, "
                  f"locked {len(locked_ok)}, deleted {len(deleted_ok)}, failed {len(failures)}")

    # Step 4: Record the host's state in nest.yaml
    if in_nest:
        upw = href.get("user_passwords") or {}
        gone = set(locked_ok) | set(deleted_ok)
        for u in list(upw):
            # Locked / deleted accounts, accounts that no longer exist, whitelisted accounts:
            # their stored passwords are not credentials anyone can use
            if u in gone or u not in present_users or u in host_whitelist or u in never:
                del upw[u]
        href["user_passwords"] = upw
        href["blacklist"] = sorted(set(href.get("blacklist") or []) | gone)
        href["whitelist"] = sorted(set(href.get("whitelist") or []) | set(never))
        passwords = dict(upw)
    else:
        passwords = dict(unchanged)
        passwords.update(verified_rotations)

    return {"host": hname, "ip": ip, "login_user": login_user, "passwords": passwords, "changed": changed}


# =============================================================================
# MAIN INTERACTIVE AUDIT WORKFLOW (METHOD 2)
# =============================================================================
def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="egg_candler.sh",
        description="Audit and rotate Linux local accounts over SSH, then print every credential for team chat.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  ./egg_candler.sh                      every Linux host in nest.yaml\n"
            "  ./egg_candler.sh --limit wookie,ashla only these hosts ('!host' skips one)\n"
            "  ./egg_candler.sh --check              what would change; changes nothing\n"
            "  ./egg_candler.sh --new-round          every auto-generated password changes\n"
            "                                        (run turkey.yml afterwards for Windows / AD)\n"
        ),
    )
    parser.add_argument("-i", "--inventory", metavar="FILE", help="inventory file (default: nest.yaml)")
    parser.add_argument("-l", "--limit", metavar="HOSTS",
                        help="comma-separated hosts (names, IPs or wildcards); '!host' excludes one")
    parser.add_argument("--check", action="store_true", help="show what would change and change nothing")
    parser.add_argument("--new-round", action="store_true",
                        help="start a new rotation round so every auto-generated password changes")
    return parser.parse_args(argv)


def main(argv=None):
    global SEED, ROUND
    args = parse_args(argv)
    check = args.check

    if not check and not has_terminal():
        sys.stderr.write(
            "[-] The Egg Candler needs an interactive terminal but was started without one, so it made NO changes.\n"
            "    Recent Ansible versions run playbook tasks detached from your terminal, so it cannot prompt from inside quail.yml.\n"
            "    Run it directly instead:   ./egg_candler.sh\n"
            "    Then verify with:          ansible-playbook playbooks/quail.yml -e candler=false\n"
        )
        sys.exit(3)

    try:
        inv_path, raw_config, targets, inv_type = load_inventory(args.inventory, allow_setup=not check)
    except FileNotFoundError as e:
        sys.stderr.write(f"[-] {e}\n")
        sys.exit(2)

    try:
        SEED, seed_source = resolve_seed(raw_config)
    except SeedMismatch as e:
        sys.stderr.write(f"[-] {e}\n")
        sys.exit(2)
    if SEED in PUBLISHED_EXAMPLE_SEEDS:
        tty_print("[!] WARNING: the rotation seed is the example from the public README - anyone can derive these passwords.")
    if os.environ.get("SEED", "").strip():
        tty_print("[i] $SEED in your shell is ignored: the seed comes from nest.yaml (change it with ./lay_egg.sh --seed).")

    ROUND = load_round(raw_config)
    if args.new_round:
        ROUND += 1

    global_policy = load_global_policy(raw_config)

    try:
        if args.limit:
            targets = apply_limit(targets, args.limit, strict=True)
        elif os.environ.get("LIMIT_HOSTS", "").strip():
            targets = apply_limit(targets, os.environ["LIMIT_HOSTS"], strict=False)
    except ValueError as e:
        sys.stderr.write(f"[-] {e}\n")
        sys.exit(2)

    tty_print("")
    tty_print("=======================================================================")
    tty_print("    BIRDHUNT - EGG CANDLER INTERACTIVE LINUX AUDITOR (METHOD 2)       ")
    tty_print("=======================================================================")
    tty_print(f"[*] Loaded inventory: {inv_path} ({len(targets)} Linux target hosts)")
    seed_note = f"from {seed_source}" if SEED else "not set yet (you will be asked)"
    tty_print(f"[*] Seed: {seed_note}; rotation round {ROUND}")
    if check:
        tty_print("[*] CHECK MODE: nothing on the hosts or in nest.yaml will change.")
    if args.new_round:
        if check:
            tty_print(f"[*] --new-round: showing what round {ROUND} would change (not saved).")
        else:
            store_round(raw_config, ROUND)
            if inv_type == "nest":
                save_inventory(inv_path, raw_config, global_policy)
            tty_print(f"[*] New rotation round {ROUND}: every auto-generated password changes this run.")
            tty_print(f"    Run ansible-playbook playbooks/turkey.yml next so Windows and AD move to round {ROUND} too.")
    tty_print("")

    ctx = {"check": check, "global_policy": global_policy, "failed_hosts": [], "inv_type": inv_type}
    done_hosts = []
    interrupted = None
    try:
        for target in targets:
            result = audit_host(target, ctx)
            if result is not None:
                done_hosts.append(result)
            if not check and inv_type == "nest":
                # Save after every host so an interruption can't lose passwords that were already rotated.
                save_inventory(inv_path, raw_config, global_policy)
    except (InputClosed, KeyboardInterrupt) as e:
        interrupted = e

    if not check:
        tty_print("")
        tty_print(f"[*] Writing updated audit policies and rotated credentials to {inv_path}...")
        save_inventory(inv_path, raw_config, global_policy)
        tty_print(f"[✓] Inventory {inv_path} successfully saved.")
        print_credentials(done_hosts)
    else:
        total = {k: sum(h["check"][k] for h in done_hosts) for k in ("rotate", "unchanged", "ask")}
        tty_print("")
        tty_print(f"[*] CHECK SUMMARY: {plural(total['rotate'], 'password')} would change, "
                  f"{total['unchanged']} already current, {total['ask']} account(s) would need a decision.")

    if interrupted is not None:
        raise interrupted

    # Alert operator if any hosts timed out or were skipped
    failed_hosts = ctx["failed_hosts"]
    if failed_hosts:
        tty_print("")
        tty_print("=======================================================================")
        tty_print(f"[!] CRITICAL OPERATOR ALERT: {len(failed_hosts)} HOST(S) TIMED OUT OR FAILED:")
        tty_print("=======================================================================")
        for th in failed_hosts:
            tty_print(f"  • {th['host']:16} (IP: {th['ip']}) - {th['reason']}")
        tty_print("-----------------------------------------------------------------------")
        tty_print("Once you resolve their credentials or network route, re-run just those hosts:")
        skipped_str = ",".join(dict.fromkeys(th["host"] for th in failed_hosts))
        tty_print(f"    ./egg_candler.sh --limit {skipped_str}")
        tty_print("=======================================================================")

    tty_print("=======================================================================")
    tty_print("    EGG CANDLER " + ("CHECK" if check else "AUDIT") + " COMPLETE - READY FOR ANSIBLE PLAYBOOK STAGES")
    tty_print("=======================================================================")


if __name__ == "__main__":
    try:
        main()
    except (InputClosed, KeyboardInterrupt):
        sys.stderr.write("\n[-] Stopped by operator. Hosts finished before this point are saved in the inventory.\n")
        sys.exit(130)
