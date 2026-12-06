#!/usr/bin/env python3
"""
=============================================================================
BIRDHUNT - "EGG CANDLER" INTERACTIVE LINUX AUDITOR & CREDENTIAL MANAGER
=============================================================================
Performs deep live security auditing of /etc/passwd and /etc/shadow over SSH:
  1. Detects and relocates unshadowed passwords from /etc/passwd to /etc/shadow.
  2. Detects rogue root UID 0 accounts (backdoors) and root GID 0 members.
  3. Detects duplicate UIDs and accounts with active passwords but invalid shells.
  4. Interactively prompts the operator (Method 2) for each account:
       r: Rotate password (prompts for new password or auto-generates on Enter)
       A: Always rotate (globally across all hosts)
       h: Always rotate (for this host)
       i: Ignore / leave untouched
       N: Never rotate (blacklist from rotation globally)
       X: Never rotate (blacklist from rotation for this host)
       d: Delete / purge user from system
  5. Updates target /etc/passwd and /etc/shadow safely and atomically.
  6. Updates nest.yaml (and inventory.yaml) with user_passwords, blacklist,
     whitelist, and updated ansible_password.
"""

import sys
import os
import time
import base64
import shlex
import yaml
import hashlib
import secrets
import string
from pathlib import Path
from datetime import datetime, timezone
from paramiko import SSHClient, AutoAddPolicy

days_since_epoch = (datetime.now(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)).days
SUDO_PASSWORD_PROMPT = b"SUDO_PASSWORD_PROMPT:"
# Example seed printed in the public README; never derive real passwords from it.
PUBLISHED_EXAMPLE_SEEDS = {"CCDC2026SecureSeed!"}
SEED = ""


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


class InputClosed(Exception):
    """The operator's terminal closed (Ctrl-D / EOF) in the middle of the audit."""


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


# =============================================================================
# PASSWORD GENERATION & HASHING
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
        import subprocess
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


def resolve_seed(raw_config):
    """Rotation seed: $SEED_VAL / $seed_val, else seed_val from nest.yaml group vars ('' if none)."""
    for key in ("SEED_VAL", "seed_val"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    children = ((raw_config or {}).get("all") or {}).get("children") or {}
    for group in ("linux", "windows"):
        val = str(((children.get(group) or {}).get("vars") or {}).get("seed_val") or "").strip()
        if val:
            return val
    return ""


def ask_seed():
    """Ask the operator for the seed instead of silently falling back to a published default."""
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


def save_inventory(inv_path, raw_config, global_policy):
    """Write the inventory atomically and readable only by the operator (it holds every password)."""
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


def gen_password(username, host):
    """Prompt operator for new password or generate a deterministic high-entropy one."""
    global SEED
    pw = tty_prompt(f"Enter password for {username} on {host} [Press Enter to auto-generate]: ")
    if not pw:
        if not SEED:
            SEED = ask_seed()
        derived = hashlib.sha256(f"{username}{host}{SEED}".encode()).hexdigest()[:20]
        pw = f"{derived}B@LL5"
        tty_print(f"  -> Generated deterministic password: {pw}")
    return pw


# =============================================================================
# INVENTORY DISCOVERY & MANAGEMENT
# =============================================================================
def find_inventory_file():
    """Locate nest.yaml or fallback to inventory.yaml."""
    for i, arg in enumerate(sys.argv):
        if arg in ("-i", "--inventory") and i + 1 < len(sys.argv):
            return Path(sys.argv[i + 1])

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


def load_inventory():
    """Load target configuration from nest.yaml or prompt interactively to initialize."""
    inv_path = find_inventory_file()

    if inv_path is None or not inv_path.exists():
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
        with open(inv_path, "w") as f:
            yaml.dump(nest_data, f, sort_keys=False, default_flow_style=False)
        tty_print(f"[+] Initialized new inventory at {inv_path}")

    with open(inv_path, "r") as f:
        raw_data = yaml.safe_load(f) or {}

    # Check if standard Ansible nest.yaml format
    if "all" in raw_data or "linux" in raw_data:
        linux_group = raw_data.get("all", {}).get("children", {}).get("linux", {})
        if not linux_group:
            linux_group = raw_data.get("linux", {})
        group_vars = linux_group.get("vars", {})
        hosts_dict = linux_group.get("hosts", {})

        targets = []
        for hname, hinfo in hosts_dict.items():
            if hinfo is None:
                hinfo = {}
            ip = hinfo.get("ansible_host", hname)
            port = int(hinfo.get("ansible_port", 22))
            login_user = hinfo.get("ansible_user", group_vars.get("ansible_user", "root"))
            login_pwd = hinfo.get("ansible_password", group_vars.get("ansible_password", ""))
            targets.append({
                "hostname": hname,
                "ip": ip,
                "port": port,
                "login_user": login_user,
                "login_password": login_pwd,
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
            "host_ref": raw_data.get("inventory", {}).get(ip, {}),
        })
    return inv_path, raw_data, targets, "legacy"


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


def load_global_policy(raw_config):
    """Per-user audit choices (A / N). Stored under all.vars so Ansible doesn't read them as a group."""
    all_group = raw_config.get("all") if isinstance(raw_config.get("all"), dict) else {}
    policy = dict(raw_config.get("global_policy") or {})          # older files kept it at the top level
    policy.update((all_group.get("vars") or {}).get("birdhunt_global_policy") or {})
    return policy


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


# =============================================================================
# MAIN INTERACTIVE AUDIT WORKFLOW (METHOD 2)
# =============================================================================
def main():
    global SEED
    if not has_terminal():
        sys.stderr.write(
            "[-] The Egg Candler needs an interactive terminal but was started without one, so it made NO changes.\n"
            "    Recent Ansible versions run playbook tasks detached from your terminal, so it cannot prompt from inside quail.yml.\n"
            "    Run it directly instead:   ./egg_candler.sh\n"
            "    Then verify with:          ansible-playbook playbooks/quail.yml -e \"seed_val=$SEED candler=false\"\n"
        )
        sys.exit(3)

    inv_path, raw_config, targets, inv_type = load_inventory()
    SEED = resolve_seed(raw_config)
    if SEED in PUBLISHED_EXAMPLE_SEEDS:
        tty_print("[!] WARNING: the rotation seed is the example from the public README - anyone can derive these passwords.")
    global_policy = load_global_policy(raw_config)
    timed_out_hosts = []

    # Respect --limit when invoked from Ansible
    limit_env = os.environ.get("LIMIT_HOSTS", "").strip()
    if limit_env:
        allowed = {h.strip() for h in limit_env.split(",") if h.strip() and not h.strip().startswith("!")}
        excluded = {h.strip()[1:] for h in limit_env.split(",") if h.strip().startswith("!")}
        if allowed and "all" not in allowed and "linux" not in allowed:
            targets = [t for t in targets if t["hostname"] in allowed]
        if excluded:
            targets = [t for t in targets if t["hostname"] not in excluded]

    tty_print("")
    tty_print("=======================================================================")
    tty_print("    BIRDHUNT - EGG CANDLER INTERACTIVE LINUX AUDITOR (METHOD 2)       ")
    tty_print("=======================================================================")
    tty_print(f"[*] Loaded inventory: {inv_path} ({len(targets)} Linux target hosts)")
    tty_print("")

    for target in targets:
        hname = target["hostname"]
        ip = target["ip"]
        port = target["port"]
        login_user = target["login_user"]
        login_pwd = target["login_password"]

        tty_print("-----------------------------------------------------------------------")
        tty_print(f"[*] Auditing Target: {hname} ({ip}:{port}) as '{login_user}'")
        tty_print("-----------------------------------------------------------------------")

        ssh = SSHClient()
        ssh.load_system_host_keys()
        ssh.set_missing_host_key_policy(AutoAddPolicy())

        try:
            ssh.connect(hostname=ip, port=port, username=login_user, password=login_pwd, timeout=5)
        except Exception as e:
            tty_print(f"[-] ERROR / TIMEOUT connecting to {hname} ({ip}:{port}): {e}")
            tty_print(f"    Skipping {hname} to avoid stalling deployment...")
            timed_out_hosts.append({"host": hname, "ip": ip, "reason": f"Connection failed/timed out: {e}"})
            continue

        try:
            _, raw_shells_bytes, _ = run_ssh_command(ssh, "cat /etc/shells | grep -v '#'", timeout=10)
            raw_shells = raw_shells_bytes.decode(errors="ignore").split("\n")
            shells = list(map(lambda a: a.strip(), filter(lambda a: len(a) > 0, raw_shells)))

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
            timed_out_hosts.append({"host": hname, "ip": ip, "reason": f"Read timeout/error: {e}"})
            try:
                ssh.close()
            except Exception:
                pass
            continue

        user_entries = []
        for line in passwd_raw.decode(errors="ignore").split("\n"):
            line = line.strip()
            if not line:
                continue
            parts = line.split(":")
            if len(parts) < 7:
                continue
            username = parts[0]
            password = parts[1]
            uid = int(parts[2])
            gid = int(parts[3])
            comment = parts[4]
            home_dir = parts[5]
            login_shell = parts[6]
            user_entries.append([username, password, uid, gid, comment, home_dir, login_shell])

        shadow_entries = []
        for line in shadow_raw.decode(errors="ignore").split("\n"):
            line = line.strip()
            if not line:
                continue
            parts = line.split(":")
            if len(parts) < 9:
                parts += [""] * (9 - len(parts))
            shadow_entries.append(parts[:9])

        # Step 1: Detect and relocate unshadowed passwords
        passwd_password_users = []
        unshadowed_entries = []
        for username, password, uid, gid, comment, home_dir, login_shell in user_entries:
            correct_password = password
            if password == "x":
                for sp in shadow_entries:
                    if sp[0] == username:
                        correct_password = sp[1]
                        break
            else:
                passwd_password_users.append((username, password))
            unshadowed_entries.append([username, correct_password, uid, gid, comment, home_dir, login_shell])

        for username, password in passwd_password_users:
            tty_print(f"[!] User '{username}' has password stored directly in /etc/passwd; relocating to /etc/shadow")
            found = False
            for i in range(len(shadow_entries)):
                if shadow_entries[i][0] == username:
                    shadow_entries[i] = [username, password, str(days_since_epoch), shadow_entries[i][3], shadow_entries[i][4], shadow_entries[i][5], shadow_entries[i][6], shadow_entries[i][7], shadow_entries[i][8]]
                    found = True
                    break
            if not found:
                shadow_entries.append([username, password, str(days_since_epoch), "0", "99999", "7", "", "", ""])

            for i in range(len(user_entries)):
                if user_entries[i][0] == username:
                    user_entries[i][1] = "x"

        # Step 2: Audit UID 0 backdoors, root GIDs, duplicate UIDs
        duplicate_uid_users = []
        root_gid_users = []
        root_uid_users = []
        unique_uids = list({item[2] for item in user_entries})
        unique_gids = list({item[3] for item in user_entries})
        next_uid = max(max(unique_uids) + 1, 1000)
        next_gid = max(max(unique_gids) + 1, 1000)

        for i in range(len(user_entries)):
            username, _, uid, gid, _, _, _ = user_entries[i]
            for j in range(len(user_entries)):
                if j >= i:
                    break
                if user_entries[j][2] == uid and username not in duplicate_uid_users:
                    if uid == 0 and username != "root" and username not in root_uid_users:
                        root_uid_users.append(username)
                    else:
                        duplicate_uid_users.append((username, uid))
                if user_entries[j][3] == gid and gid == 0 and username != "root" and username not in root_gid_users:
                    root_gid_users.append(username)

        users_to_delete = []
        uid_reassignments = []
        gid_reassignments = []
        blacklist_never_rotate = []
        whitelist_keep = []

        # Interactive handling for rogue UID 0 accounts
        for username in root_uid_users:
            tty_print(f"[CRITICAL ALERT] User '{username}' has UID 0 (Acting as root backdoor!)")
            user_input = "0"
            while user_input not in ("r", "d", "i"):
                user_input = tty_prompt(f"Select action for UID 0 backdoor '{username}': [r=reassign UID, d=delete user, i=ignore]: ")
            if user_input == "r":
                uid_reassignments.append((username, next_uid))
                tty_print(f"[+] Queued UID reassignment for '{username}' -> {next_uid}")
                next_uid += 1
            elif user_input == "d":
                users_to_delete.append(username)
                tty_print(f"[+] Flagged backdoor '{username}' for deletion")

        # Interactive handling for root GID 0 accounts
        for username in root_gid_users:
            tty_print(f"[WARNING] User '{username}' has primary GID 0 (In root group!)")
            user_input = "0"
            while user_input not in ("r", "d", "i"):
                user_input = tty_prompt(f"Select action for root GID user '{username}': [r=reassign GID, d=delete user, i=ignore]: ")
            if user_input == "r":
                gid_reassignments.append((username, next_gid))
                tty_print(f"[+] Queued GID reassignment for '{username}' -> {next_gid}")
                next_gid += 1
            elif user_input == "d":
                users_to_delete.append(username)
                tty_print(f"[+] Flagged '{username}' for deletion")

        for username, uid in duplicate_uid_users:
            tty_print(f"[!] Warning: User '{username}' has duplicate UID {uid}.")

        # Step 3: Interactive User Password Auditing & Rotation Prompting (Method 2)
        password_rotations = {}
        rotated_hashes = {}
        for username, password, uid, gid, comment, home_dir, login_shell in unshadowed_entries:
            # Skip accounts that are already locked, disabled, or marked for deletion
            if password.startswith("!") or password.startswith("*") or len(password) == 0:
                continue
            if username in users_to_delete:
                continue

            has_shell = login_shell in shells
            shell_note = "Valid shell" if has_shell else f"NO SHELL ({login_shell})"
            tty_print(f"[?] User: '{username}' (UID: {uid}, Shell: {shell_note})")

            # Check existing policy
            policy = global_policy.get(username, "ask")
            if policy == "ask":
                user_input = "0"
                while user_input not in ("r", "A", "h", "i", "N", "X", "d"):
                    user_input = tty_prompt(
                        f"    Action for '{username}'? [r=rotate, A=always rotate, h=always for host, i=ignore, N=never rotate (blacklist), X=never rotate for host, d=delete]: "
                    )
                if user_input == "r":
                    policy = "rotate"
                elif user_input == "A":
                    policy = "always"
                    global_policy[username] = "always"
                elif user_input == "h":
                    policy = "always"
                elif user_input == "i":
                    policy = "ignore"
                elif user_input == "N":
                    policy = "never"
                    global_policy[username] = "never"
                elif user_input == "X":
                    policy = "never"
                elif user_input == "d":
                    policy = "delete"

            if policy in ("rotate", "always"):
                new_pw = gen_password(username, hname)
                password_rotations[username] = new_pw
                rotated_hashes[username] = hash_shadow_password(new_pw)

            elif policy == "never":
                blacklist_never_rotate.append(username)
                whitelist_keep.append(username)
                tty_print(f"    -> '{username}' will never be rotated (added to this host's whitelist).")

            elif policy == "delete":
                users_to_delete.append(username)
                tty_print(f"    -> Added '{username}' to deletion blacklist.")

        tty_print("")
        tty_print(f"[*] Summary for {hname}: {len(password_rotations)} passwords to rotate, {len(users_to_delete)} users to delete, {len(blacklist_never_rotate)} blacklisted from rotation.")
        confirm = tty_prompt(f"Ready to apply changes to {hname}? [y/n, default: y]: ", default="y")
        if confirm.lower() in ("y", "yes", ""):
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

            # Rotate passwords safely via usermod -p (preserves SELinux context) with chpasswd/pw fallback
            verified_rotations = {}
            failed_rotations = []
            for u, new_pw in password_rotations.items():
                rotate_cmd = build_rotate_cmd(u, rotated_hashes[u], new_pw)
                try:
                    rc_r, _, err_r = run_privileged_command(ssh, rotate_cmd, login_user, login_pwd, timeout=10)
                    if rc_r == 0:
                        verified_rotations[u] = new_pw
                        tty_print(f"[✓] Rotated password for '{u}' on {hname}")
                    else:
                        msg = err_r.decode(errors="ignore").strip() or f"exit code {rc_r}"
                        failed_rotations.append(f"{u}: {msg}")
                        tty_print(f"[-] FAILED rotating '{u}' on {hname}: {msg}")
                except Exception as e:
                    failed_rotations.append(f"{u}: {e}")
                    tty_print(f"[-] TIMEOUT/ERROR rotating '{u}' on {hname}: {e}")

            if failed_rotations:
                timed_out_hosts.append({"host": hname, "ip": ip, "reason": "; ".join(failed_rotations)})

            # Delete users via userdel / pw if requested
            verified_deletions = []
            for u in users_to_delete:
                q_user = shlex.quote(u)
                rc_d, _, err_d = run_privileged_command(
                    ssh,
                    sh_c(f"if command -v userdel >/dev/null 2>&1; then userdel -r {q_user}; elif command -v pw >/dev/null 2>&1; then pw userdel {q_user} -r; fi"),
                    login_user,
                    login_pwd,
                    timeout=10,
                )
                if rc_d == 0:
                    verified_deletions.append(u)
                    tty_print(f"[✓] Deleted user '{u}' on {hname}")
                else:
                    tty_print(f"[-] Failed deleting user '{u}' on {hname}: {err_d.decode(errors='ignore').strip()}")

            # Step 4: Synchronize ONLY verified changes back to nest.yaml
            if inv_type == "nest":
                href = target["host_ref"]
                href.setdefault("user_passwords", {})
                for u, p in verified_rotations.items():
                    href["user_passwords"][u] = p
                    if u == login_user:
                        href["ansible_password"] = p
                        login_pwd = p

                # Update blacklist (deleted rogue accounts)
                cur_bl = set(href.get("blacklist", []))
                for u in verified_deletions:
                    cur_bl.add(u)
                href["blacklist"] = sorted(list(cur_bl))

                # Update whitelist / do_not_rotate
                cur_wl = set(href.get("whitelist", []))
                for u in whitelist_keep:
                    cur_wl.add(u)
                    if u in href["user_passwords"]:
                        del href["user_passwords"][u]
                href["whitelist"] = sorted(list(cur_wl))

        ssh.close()
        # Save after every host so an interruption can't lose passwords that were already rotated.
        save_inventory(inv_path, raw_config, global_policy)

    # Step 5: Save updated choices back to nest.yaml
    tty_print("")
    tty_print(f"[*] Writing updated audit policies and rotated credentials to {inv_path}...")
    save_inventory(inv_path, raw_config, global_policy)
    tty_print(f"[✓] Inventory {inv_path} successfully saved.")

    # Alert operator if any hosts timed out or were skipped
    if timed_out_hosts:
        tty_print("")
        tty_print("=======================================================================")
        tty_print(f"[!] CRITICAL OPERATOR ALERT: {len(timed_out_hosts)} HOST(S) TIMED OUT OR FAILED:")
        tty_print("=======================================================================")
        for th in timed_out_hosts:
            tty_print(f"  • {th['host']:16} (IP: {th['ip']}) - {th['reason']}")
        tty_print("-----------------------------------------------------------------------")
        tty_print("These hosts were skipped to keep your deployment moving.")
        tty_print("Once you resolve their credentials or network route, re-run them with:")
        skipped_str = ",".join(th['host'] for th in timed_out_hosts)
        tty_print(f"    ansible-playbook playbooks/quail.yml --limit \"{skipped_str}\"")
        tty_print("=======================================================================")

    tty_print("=======================================================================")
    tty_print("    EGG CANDLER AUDIT COMPLETE - READY FOR ANSIBLE PLAYBOOK STAGES    ")
    tty_print("=======================================================================")


if __name__ == "__main__":
    try:
        main()
    except (InputClosed, KeyboardInterrupt):
        sys.stderr.write("\n[-] Stopped by operator. Hosts finished before this point are saved in the inventory.\n")
        sys.exit(130)
