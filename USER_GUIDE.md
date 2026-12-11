# BirdHunt - Collegiate Cyber Defense Competition (CCDC) Operational Guide

> **COMPETITION DIRECTIVE**: You have **NO** access to the competition environment prior to the match. The only asset you bring into the competition is this repository.
>
> This guide is an exact, minute-by-minute operational runbook starting at **Minute 0:00** when you sit down at the Jumpbox keyboard in a **fresh environment**.

---

## Pre-Competition Checklist (Already Packaged in This Repo)

This repository is pre-packaged to be **100% self-contained and air-gapped**:
- **Offline Python Wheels**: Pre-downloaded in `./wheelhouse/` (`pywinrm`, `requests-ntlm`, `passlib`, `cryptography`, `paramiko`, `scp`, etc.).
- **Ansible Collections**: Pre-installed in `./collections/` (`ansible.windows`, `community.windows`, `community.general`, `ansible.posix`, `community.crypto`).
- **Offline Agent & Tool Binaries**: Pre-staged in `./playbooks/files/` (Wazuh installer, Linux `.deb`/`.rpm`, Windows `.msi`, `Sysmon64.exe`, `sysmonconfig.xml`, `SysinternalsSuite`, `MBSetup.exe`, `linpeas.sh`).
- **GitHub File-Size Compliance**: Large binaries (`MBSetup.exe` and `SysinternalsSuite.zip`) are split into `< 80 MB` chunks (`.part_*`). `./hatch_egg.sh` automatically reassembles them upon clone.
- **Empty Competition Inventory**: Ships with an empty [`nest.yaml`](file:///Users/matt/Desktop/BirdHunt/nest.yaml) ready to be populated for the live environment (sample reference preserved in [`nest.example.yaml`](file:///Users/matt/Desktop/BirdHunt/nest.example.yaml)).

---

## Obfuscation & File Taxonomy Reference

| Component | File | Operational Purpose |
| :--- | :--- | :--- |
| **Inventory** | **[`nest.yaml`](file:///Users/matt/Desktop/BirdHunt/nest.yaml)** | Master target host & credential inventory ("The Nest") |
| **Inventory Wizard** | **[`lay_egg.sh`](file:///Users/matt/Desktop/BirdHunt/lay_egg.sh)** | [Lay Egg] Interactive builder for `nest.yaml` + Windows domain setup + Ping test |
| **Jumpbox Setup** | **[`hatch_egg.sh`](file:///Users/matt/Desktop/BirdHunt/hatch_egg.sh)** | [Hatch Egg] Air-gapped dependency installer & binary reassembler |
| **Master Orchestrator** | **[`playbooks/birdshot.yml`](file:///Users/matt/Desktop/BirdHunt/playbooks/birdshot.yml)** | [Bird Shot] Master playbook (executes Phases 1–4 in one run) |
| **Network Discovery** | **[`playbooks/snipe.yml`](file:///Users/matt/Desktop/BirdHunt/playbooks/snipe.yml)** | [Snipe] Port/listener enumeration & connection graph rendering |
| **Linux Lockdown** | **[`playbooks/quail.yml`](file:///Users/matt/Desktop/BirdHunt/playbooks/quail.yml)** | [Quail] Egg Candler interactive user audit, UID 0 lock, & password rotation |
| **Windows & AD Lockdown** | **[`playbooks/turkey.yml`](file:///Users/matt/Desktop/BirdHunt/playbooks/turkey.yml)** | [Turkey] Deterministic Windows local & Active Directory credential rotation |
| **Windows Tooling** | **[`playbooks/partridge.yml`](file:///Users/matt/Desktop/BirdHunt/playbooks/partridge.yml)** | [Partridge] Deploy Sysinternals Suite & Malwarebytes |
| **Linux Tooling** | **[`playbooks/pheasant.yml`](file:///Users/matt/Desktop/BirdHunt/playbooks/pheasant.yml)** | [Pheasant] Deploy IR tools, `triage.sh`, and `check_integrity.sh` |
| **SIEM & Telemetry** | **[`playbooks/guineafowl.yml`](file:///Users/matt/Desktop/BirdHunt/playbooks/guineafowl.yml)** | [Guineafowl] Air-gapped Wazuh Manager, Agent & Sysmon |
| **User Audit Wrapper** | **[`egg_candler.sh`](file:///Users/matt/Desktop/BirdHunt/egg_candler.sh)** | [Egg Candler] Standalone launcher for `SCRIPTS/candled_egg.py` |
| **Credential Printout** | **`peek_nest.sh`** | [Peek Nest] Prints the passwords stored in `nest.yaml` (all, one host, or one value) for team chat |

---

## Minute-by-Minute Competition Runbook (T-0:00 to T-0:15)

```mermaid
flowchart TD
    M0["T-0:00 - T-0:01<br/>git clone & chmod"] --> M1["T-0:01 - T-0:03<br/>Bootstrap Jumpbox (hatch_egg.sh)"]
    M1 --> M3["T-0:03 - T-0:05<br/>Build nest.yaml (lay_egg.sh)"]
    M3 --> M5["T-0:05 - T-0:06<br/>Verify Ping & win_ping"]
    M5 --> M6["T-0:06 - T-0:08<br/>Phase 1: Network Map (snipe.yml)"]
    M6 --> M8["T-0:08 - T-0:11<br/>Phase 2: Passwords (quail.yml & turkey.yml)"]
    M8 --> M11["T-0:11 - T-0:13<br/>Phase 3: Tools (pheasant.yml & partridge.yml)"]
    M11 --> M13["T-0:13 - T-0:15<br/>Phase 4: Wazuh & Sysmon (guineafowl.yml)"]
```

---

### Minute 0:00 – 0:01 | Clone & Permissions
Sit down at the Jumpbox terminal and pull down the repository:
```bash
git clone -b matt-kit https://github.com/49thSecurityDivision/birdhunt.git
cd birdhunt
chmod +x lay_egg.sh hatch_egg.sh bake_egg.sh crack_egg.sh egg_candler.sh peek_nest.sh SCRIPTS/*.sh SCRIPTS/*.py
```

---

### Minute 0:01 – 0:03 | Bootstrap Jumpbox (`hatch_egg.sh`)
Initialize offline Python wheels, verify pre-packaged Ansible collections, and reassemble split tool installers:
```bash
sudo ./hatch_egg.sh
```
When `./hatch_egg.sh` finishes, it will detect that `nest.yaml` is empty and prompt:
```text
[?] Would you like to build your inventory now with './lay_egg.sh'? [Y/n]:
```
Press **`Y`** (or Enter) to launch the Inventory Wizard immediately.

* `hatch_egg.sh` prints `HATCH COMPLETE` only if every check passed. Otherwise it ends with a list of what is still missing (Python modules, collections, a usable `sudo`). Fix those before moving on.
* When started with `sudo`, it launches the wizard as **you**, not root, so `nest.yaml` stays yours.

---

### Minute 0:03 – 0:05 | Populate the "Nest" (`./lay_egg.sh`)
*(If not launched automatically from `hatch_egg.sh`, run `./lay_egg.sh`)*

1. **Global Defaults**:
   - Default Linux username (`root`), password, SSH port (`22`).
   - **Default Windows domain** (e.g., `STAR-BARS` or `corp.local` — or leave blank for workgroup/local).
   - Default Windows username (`administrator`), password, WinRM port (`5985`).
   - Competition password rotation `seed_val` (typed hidden and entered twice; the wizard warns if you use the published example seed). `nest.yaml` holds every password, so it is saved readable only by you (mode 600).
   - This is the **only** place the seed lives: the Egg Candler, `quail.yml` and `turkey.yml` all read it from `nest.yaml`. Change it later with `./lay_egg.sh --seed`. Re-running `./lay_egg.sh` keeps your saved A/N choices and the rotation round.
2. **Add Hosts** (Interactive Step-by-Step OR Batch Paste):
   - **Interactive Mode (1)**: Prompts for Hostname, IP, OS (`l`/`w`), Port, **Windows Domain** (`none` for standalone/local, or NetBIOS/FQDN like `STAR-BARS`), Username, Password, and Whitelist (scored/protected accounts like `serveradmin`, `scoreuser`).
   - **Batch Paste Mode (2)**: Paste lines formatted as `hostname, ip, os, [password], [whitelist], [domain]`.
3. **Automated Connectivity Check**:
   - Confirm **`Y`** when asked to run the ping check.
   - It automatically executes:
     - `ansible linux,jumpbox -m ping` (for SSH / Jumpbox)
     - `ansible windows -m ansible.windows.win_ping` (for WinRM)

---

### Minute 0:05 – 0:06 | The "Ping Gate" (Re-Checking Access)
Whenever you need to test connectivity manually, test Linux and Windows with their proper modules (do **not** use `-m ping` on Windows hosts):
```bash
ansible linux,jumpbox -m ping
ansible windows -m ansible.windows.win_ping
```

* **Green (`SUCCESS`):** Host is ready.
* **Red (`UNREACHABLE` / `AUTH FAILED`):**
  * **Windows `Connection refused` (5985):** Enable WinRM on that VM console (see Troubleshooting #3 below).
  * **Windows `credentials were rejected`:** Check domain prefix (`DOMAIN\administrator`) or unique inject password in `nest.yaml`.
  * **Golden Rule:** Never wait on 1–2 stubborn boxes. Exclude them with `--limit` (e.g., `--limit 'all,!tat10ine'`) and lock down every working host immediately.

---

### Minute 0:06 – 0:08 | Phase 1: Network Topology & Listener Map (`snipe.yml`)
Capture baseline listening sockets and established connections before hardening:
```bash
ansible-playbook playbooks/snipe.yml
```
* Supports Linux (`ss`), BSD appliances (`sockstat`), and Windows (`Get-NetTCPConnection`), and records each host's OS.
* Automatically skips unreachable/hung hosts (15s preflight, 30s enumeration / 60s task timeout) and prints a summary alert at the end.
* Writes to `network-maps/`:
  * **`inventory-<time>.md` / `.csv`**: asset inventory (host, IP, OS, role guess, services, who connects to whom, connections to addresses outside the inventory). It is written first, so it exists even if the drawing fails: hand it in for an asset-inventory inject.
  * `network-<time>.json`: everything collected.
  * `network-<time>.png` / `.svg`: the map, drawn last.
* Open the newest map on the jumpbox desktop:
  ```bash
  xdg-open "$(ls -t network-maps/network-*.png | head -n 1)"
  ```

---

### Minute 0:08 – 0:11 | Phase 2: Credential Lockdown & Backdoor Eradication

The seed comes from `nest.yaml` (set by `./lay_egg.sh`). There is nothing to set in your shell and no `-e seed_val` to pass: a `-e seed_val` that differs from `nest.yaml` is refused, so Linux and Windows can't end up on different seeds.

Both rotation tools print every new credential at the end, one block per host, ready to paste into team chat. Reprint them any time with `./peek_nest.sh` (all hosts), `./peek_nest.sh <host>`, or `./peek_nest.sh <host> <user>` (just the password).

#### Step 2A: Linux User Audit & Lockdown ([`quail.yml`](file:///Users/matt/Desktop/BirdHunt/playbooks/quail.yml))
*(Tip: If you have a FreeBSD/pfSense router like `routooine` in the `linux` group, skip it or audit it separately with `--limit 'linux,!routooine'`)*

```bash
# 1. Interactive Egg Candler audit (Method 2) - run it directly, it needs your terminal:
./egg_candler.sh
# 2. Verification, safety backups & lockdown (the candler step is already done):
ansible-playbook playbooks/quail.yml -e candler=false
```
> **Why two commands?** ansible-core 2.19+ runs playbook tasks without access to your terminal, so the candler can't prompt from inside `quail.yml`. If you run `quail.yml` without `candler=false`, it notices, changes nothing, and ends with a **CRITICAL OPERATOR ALERT** saying Linux passwords were **not** rotated.

* **Egg Candler (Interactive Audit):**
  * Options:
    ```bash
    ./egg_candler.sh --limit wookie,ashla   # only these hosts ('!host' skips one; unknown names are an error)
    ./egg_candler.sh --check                # what would change; changes nothing, asks nothing
    ./egg_candler.sh --new-round            # every auto-generated password changes (e.g. after a compromise)
    ```
    After `--new-round`, run `ansible-playbook playbooks/turkey.yml` so Windows and AD move to the new round too.
  * Connects over SSH to each Linux box and flags rogue UID 0 / GID 0 accounts and unshadowed passwords. Stock accounts in the root group (`operator`, `sync`, `shutdown`, `halt` on Red Hat / Alpine) are only noted.
  * Accounts on the host's `whitelist` in `nest.yaml` (scoring accounts) are never rotated and never prompted.
  * Asks once per account and remembers **A** and **N** for every host:
    `[r=rotate, A=always rotate, h=always for host, i=ignore, N=never rotate, X=never for host, l=lock, d=delete]`
    * **A** / **h** auto-generate `SHA256(user + host + seed)[:20] + "B@LL5"` with no further prompts. **r** lets you type a password (Enter = auto-generate).
    * **l** locks the account: password locked, account expired, login shell `nologin`. **d** (delete, home directory kept) is offered only for regular accounts (UID 1000+, home not `/` or `/root`).
  * Skips any account whose password is already the one it would set, so a re-run reports `unchanged` and leaves `/etc/shadow` alone. Each host ends with `rotated N, unchanged M, locked L, deleted D, failed F`.
  * Rotates passwords safely via `usermod -p` / `chpasswd` / `pw` (preserving SELinux context) and updates `nest.yaml` **only** when verified (`rc == 0`).
  * Saves `nest.yaml` after every host, so stopping early (Ctrl-C) keeps the passwords already changed.
* **Play 2 (Verification & Safety Backups):**
  * Backs up `/etc/passwd` & `/etc/shadow` to `/root/birdhunt_backups/`, locks remaining rogue UID 0 accounts, and keeps `blacklist` users locked (it locks instead of deleting).
* *(Optional Automated Non-Interactive Batch Mode, prints the rotated credentials at the end)*:
  ```bash
  ansible-playbook playbooks/quail.yml -e interactive=false
  ```

#### Step 2B: Windows & Active Directory Lockdown ([`turkey.yml`](file:///Users/matt/Desktop/BirdHunt/playbooks/turkey.yml))
```bash
ansible-playbook playbooks/turkey.yml

# Or only the Active Directory Domain Controllers / only the member servers:
ansible-playbook playbooks/turkey.yml --tags ad
ansible-playbook playbooks/turkey.yml --tags local_passwords
```
* **Domain Controllers:** Automatically detects DC role, rotates enabled AD users (`SHA256(SamAccountName + NetBIOSDomain + SEED)[:20] + "B@LL5"`), skips `krbtgt` / machine accounts (`*$`) / SPN service accounts / `whitelist`, and exports rotated credentials to **`credentials/ad_credentials_<DC>.csv`** on the Jumpbox.
* **Member Servers & Workstations:** Disables `Guest` and rotates local enabled users + `Administrator` (`SHA256(user + host + SEED) + "B@LL5"`).
* **Only passwords change.** turkey no longer sets "password never expires" or "cannot change password". It records every AD account's flags before rotating and compares them afterwards; if anything else changed, it prints a CRITICAL alert and fails the run after the new passwords are saved. It also reports how many accounts already had "password never expires" set, so the team can decide about them.
* **Credential printout:** every new Windows and AD password is printed at the end, per host, ready for team chat.
* **Automatic `nest.yaml` Synchronization:** Every rotated password (Active Directory domain users, domain-joined member server `ansible_password`, and local Windows accounts) is automatically written back into [`nest.yaml`](file:///Users/matt/Desktop/BirdHunt/nest.yaml) under `user_passwords:` and `ansible_password:` so subsequent playbooks and `win_ping` commands work seamlessly.

---

### Minute 0:11 – 0:13 | Phase 3: Defensive Tooling Deployment

#### Step 3A: Linux Defensive Tools ([`pheasant.yml`](file:///Users/matt/Desktop/BirdHunt/playbooks/pheasant.yml))
```bash
ansible-playbook playbooks/pheasant.yml
```
* Installs `lsof`, `tcpdump`, `htop`, `psmisc`, `strace`, `auditd`, `debsums`, `tmux`, `net-tools`, and starts `auditd`.
* Deploys **`/opt/birdhunt/tools/triage.sh`** and **`/opt/birdhunt/tools/check_integrity.sh`**.

#### Step 3B: Windows Defensive Tools ([`partridge.yml`](file:///Users/matt/Desktop/BirdHunt/playbooks/partridge.yml))
```bash
ansible-playbook playbooks/partridge.yml
```
* Pushes `SysinternalsSuite.zip` and `MBSetup.exe` from `playbooks/files/` (targets need no internet; it downloads on the target only if a file isn't staged), extracts Sysinternals to `C:\Tools\Sysinternals` (added to `PATH`), and stages `C:\Temp\Installers\MBSetup.exe`. Large copies over WinRM can take several minutes per host.

---

### Minute 0:13 – 0:15 | Phase 4: Wazuh SIEM & Sysmon ([`guineafowl.yml`](file:///Users/matt/Desktop/BirdHunt/playbooks/guineafowl.yml))
```bash
ansible-playbook playbooks/guineafowl.yml
# Or pass -K upfront if you did not set a Jumpbox sudo password in nest.yaml:
ansible-playbook -K playbooks/guineafowl.yml
```
* Deploys Wazuh Manager/Indexer/Dashboard on the Jumpbox (credentials saved to `wazuh_credentials.txt` and synced to `nest.yaml` under `jumpbox`), offline `.deb`/`.rpm`/`.msi` agents, and Sysmon64 with SwiftOnSecurity baseline config. If `ansible_become_password` is omitted from `localhost` in `nest.yaml` and `-K` is not passed, it prompts once interactively for the Jumpbox `sudo` password instead of failing.
* **The team already runs a Wazuh manager?** Use it instead of installing a second one:
  ```bash
  ansible-playbook playbooks/guineafowl.yml -e wazuh_manager_ip=192.168.220.50
  ansible-playbook playbooks/guineafowl.yml -e deploy_agents=false   # Sysmon only
  ```
* **Preflight (about 10 seconds):** before the 10-20 minute manager install, it checks for ~4 GB RAM, 2 CPU cores, and a route to `packages.wazuh.com` (the all-in-one install downloads the whole stack; it is not offline). If a check fails it skips the manager with one alert and still deploys Sysmon; agents are skipped because they need a manager. An installer failure no longer ends the playbook either.
* **Debian 13 jumpbox:** the bundled installer lists `software-properties-common`, which Debian 13 no longer ships (that aborted the install in the Dec 7 exam). It never uses the package, so guineafowl removes it from its temporary copy of the installer when apt has no candidate for it.
* **Ubuntu 25.10+ / 26.04 jumpbox:** `sudo` there is `sudo-rs`, whose password prompt Ansible can't answer (become just times out). `guineafowl.yml` and `snipe.yml` switch the jumpbox to the classic `/usr/bin/sudo.ws` automatically, and `lay_egg.sh` records `ansible_become_exe: /usr/bin/sudo.ws` for `localhost` in `nest.yaml`.

---

## Global Timeout & Resilience Guarantees

Every playbook (`snipe`, `quail`, `turkey`, `partridge`, `pheasant`, `guineafowl`, `balrog_observability`, `ssh_keygen`) enforces:
1. **15s Preflight Check:** Unreachable hosts exit cleanly at the start without stalling other machines.
2. **60s Per-Task Timeout (`task_timeout = 60` in `ansible.cfg`):** Any remote task hanging over 60 seconds is automatically terminated and rescued (`block`/`rescue`) so the fleet keeps moving. *(Exceptions: the Egg Candler and the local Wazuh Manager install run with `timeout: 0`; the Active Directory rotation gets 10 minutes and Partridge's installer transfers 15 minutes.)*
3. **End-of-Run Alert Banner:** Any timed-out or unreachable host is reported at the end with the exact `--limit` retry command.

---

## Fast-Track Option: All-in-One "Bird Shot" Pipeline

Once `nest.yaml` is populated via `./lay_egg.sh` and verified via ping/`win_ping`, you can execute **Phases 1 through 4 in a single run** (which automatically carries rotated in-memory Windows credentials through Phases 3 and 4):

```bash
./egg_candler.sh                     # interactive Linux audit first (needs your terminal)
ansible-playbook playbooks/birdshot.yml -e candler=false

# Or fully unattended (Linux passwords batch-rotated from the seed, no prompts):
ansible-playbook playbooks/birdshot.yml -e interactive=false
```

Or run specific tagged phases:
```bash
ansible-playbook playbooks/birdshot.yml --tags map
ansible-playbook playbooks/birdshot.yml --tags passwords -e candler=false
ansible-playbook playbooks/birdshot.yml --tags tools
ansible-playbook playbooks/birdshot.yml --tags wazuh
```

---

## Competition Troubleshooting & Contingencies

### 1. Recalculate Deterministic Passwords Manually
The stored values are one command away: `./peek_nest.sh <host> <user>`. To recompute one from the seed, use the formulas below. If `./egg_candler.sh --new-round` has been used, replace `YOUR_SEED` with `YOUR_SEED#N`, where N is `rotation_round` under `all.vars` in `nest.yaml`.
* **Windows Active Directory Account (`deathstar` DC):**
  ```bash
  python3 -c "import hashlib; print(hashlib.sha256(('Administrator' + 'NETBIOS_DOMAIN' + 'YOUR_SEED').encode()).hexdigest()[:20] + 'B@LL5')"
  ```
* **Windows Local Account (Member Servers):**
  ```bash
  python3 -c "import hashlib; print(hashlib.sha256(('administrator' + 'HOSTNAME' + 'YOUR_SEED').encode()).hexdigest() + 'B@LL5')"
  ```
* **Linux Account (`candled_egg.py` / `quail.yml`):**
  ```bash
  python3 -c "import hashlib; print(hashlib.sha256(('root' + 'HOSTNAME' + 'YOUR_SEED').encode()).hexdigest()[:20] + 'B@LL5')"
  ```

### 2. Emergency Linux Rollback
```bash
sudo cp /root/birdhunt_backups/passwd.*.bak /etc/passwd
sudo cp /root/birdhunt_backups/shadow.*.bak /etc/shadow
```

### 3. WinRM Connection Refused (Port 5985) on Windows
Run in PowerShell (as Administrator) on the target VM console:
```powershell
winrm quickconfig -q
Enable-PSRemoting -Force -SkipNetworkProfileCheck
Set-Item -Path WSMan:\localhost\Service\Auth\Negotiate -Value $true
Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $true
netsh advfirewall firewall add rule name="WinRM 5985" dir=in action=allow protocol=TCP localport=5985
Restart-Service WinRM
```

### 4. Re-Running Only Skipped / Timed-Out Hosts
Every phase alerts you at the end if any hosts timed out or failed, printing the exact `--limit` command to re-run just those hosts once fixed:
```bash
./egg_candler.sh --limit host1,host2
ansible-playbook playbooks/quail.yml -e candler=false --limit "host1,host2"
ansible-playbook playbooks/turkey.yml --limit "win1"
```

### 5. Jumpbox `sudo` Times Out in Ansible (Ubuntu 25.10+ / 26.04)
Symptom: `Timed out waiting for become success or become password prompt` on `localhost`. Ubuntu now ships `sudo-rs`, and Ansible can't answer its password prompt. The playbooks switch to the classic `/usr/bin/sudo.ws` automatically; for ad-hoc commands add it yourself:
```bash
ansible localhost -b -K -e ansible_become_exe=/usr/bin/sudo.ws -m command -a whoami
```
Linux *targets* on Ubuntu 25.10+ need the same only if you log in as a non-root user: add `ansible_become_exe: /usr/bin/sudo.ws` to that host in `nest.yaml`.

### 6. `externally-managed-environment` From pip
Ubuntu 23.04+ / Debian 12+ block system-wide `pip install` (PEP 668). `hatch_egg.sh` installs the distro packages first (`python3-yaml`, `python3-paramiko`, `python3-passlib`, `python3-winrm`, `python3-requests-ntlm`) and uses pip only for modules that are still missing. The wheelhouse's `pyyaml` and `cffi` wheels are built for Python 3.10/3.11 only, so on newer jumpboxes those must come from the distro.

### 7. `Failed to create temporary directory` on One Host
Ansible keeps its temp files in `~/.ansible/tmp` on each target. If one host can't use its home directory, set a root-owned path for that host only in `nest.yaml` (e.g. `ansible_remote_tmp: /root/.ansible/tmp`). Don't point it at a shared `/tmp` path: anyone with a shell on the box could tamper with what Ansible runs as root.
