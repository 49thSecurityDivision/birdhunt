#!/usr/bin/env bash
# =============================================================================
# BIRDHUNT - "HATCH EGG" JUMPBOX BOOTSTRAP SCRIPT (100% OFFLINE-CAPABLE)
#
# Initializes Jumpbox dependencies for CCDC.
# Automatically detects offline pre-packaged assets in the repository:
#   1. Local Python wheels in ./wheelhouse/ (installs via --no-index)
#   2. Local Ansible collections in ./collections/
#   3. Local agent installers in ./playbooks/files/
# Tolerates completely air-gapped jumpboxes where apt/dnf repositories are unreachable.
# =============================================================================

set -uo pipefail

# Locate repository root (handles direct execution, symlinks, and working directory)
if [ -f "./nest.yaml" ] || [ -d "./playbooks" ]; then
    BASE_DIR="$(pwd)"
else
    SOURCE="${BASH_SOURCE[0]}"
    while [ -L "$SOURCE" ]; do
        DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
        SOURCE="$(readlink "$SOURCE")"
        [[ $SOURCE != /* ]] && SOURCE="$DIR/$SOURCE"
    done
    SCRIPT_DIR="$(cd -P "$(dirname "$SOURCE")" && pwd)"
    if [ -f "${SCRIPT_DIR}/nest.yaml" ]; then
        BASE_DIR="${SCRIPT_DIR}"
    else
        BASE_DIR="$(cd -P "${SCRIPT_DIR}/.." && pwd)"
    fi
fi

WHEELHOUSE="${BASE_DIR}/wheelhouse"
COLLECTIONS_DIR="${BASE_DIR}/collections"
FILES_DIR="${BASE_DIR}/playbooks/files"

# Ensure both 'scripts' and 'SCRIPTS' resolve on case-sensitive Linux filesystems
if [ ! -e "${BASE_DIR}/scripts" ] && [ ! -L "${BASE_DIR}/scripts" ]; then
    ln -sf SCRIPTS "${BASE_DIR}/scripts" 2>/dev/null || true
fi

echo "========================================================"
echo "    BIRDHUNT - HATCHING JUMPBOX ENVIRONMENT (OFFLINE)   "
echo "========================================================"

if [ "$EUID" -ne 0 ]; then
    SUDO="sudo"
else
    SUDO=""
fi

PROBLEMS=()
OPERATOR="${SUDO_USER:-}"

# Files created while running under sudo should belong to the operator, who runs ansible-playbook
give_to_operator() {
    if [ "$EUID" -eq 0 ] && [ -n "$OPERATOR" ] && [ "$OPERATOR" != "root" ]; then
        chown -R -h "$OPERATOR" "$@" 2>/dev/null || true
    fi
}

# Run a command as the operator when this script itself runs under sudo
run_as_operator() {
    if [ "$EUID" -eq 0 ] && [ -n "$OPERATOR" ] && [ "$OPERATOR" != "root" ]; then
        local op_home
        op_home="$(getent passwd "$OPERATOR" 2>/dev/null | cut -d: -f6)"
        [ -n "$op_home" ] || op_home="$(eval echo "~${OPERATOR}")"
        sudo -u "$OPERATOR" env HOME="${op_home:-/home/$OPERATOR}" "$@"
    else
        "$@"
    fi
}

# Install system packages. If the batch fails (e.g. one name doesn't exist on this distro),
# retry one at a time so a single missing package doesn't block the rest.
pkg_install() {
    local mgr="$1"; shift
    local p failed=""
    case "$mgr" in
        apt) $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" && return 0 ;;
        dnf) $SUDO dnf install -y "$@" && return 0 ;;
    esac
    echo "[!] Batch install failed; retrying one package at a time..."
    for p in "$@"; do
        case "$mgr" in
            apt) $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y "$p" >/dev/null 2>&1 ;;
            dnf) $SUDO dnf install -y "$p" >/dev/null 2>&1 ;;
        esac || failed="${failed} ${p}"
    done
    [ -z "$failed" ] || echo "[-] Could not install:${failed}"
}

[ -L "${BASE_DIR}/scripts" ] && give_to_operator "${BASE_DIR}/scripts"

# 1. Check if Jumpbox has internet access to system repositories
echo "[*] Checking repository / internet connectivity..."
HAS_INTERNET=false
if curl -s --connect-timeout 3 -I "https://packages.wazuh.com" >/dev/null 2>&1 || \
   curl -s --connect-timeout 3 -I "https://archive.ubuntu.com" >/dev/null 2>&1 || \
   curl -s --connect-timeout 3 -I "https://galaxy.ansible.com" >/dev/null 2>&1; then
    HAS_INTERNET=true
    echo "[+] Internet connectivity detected."
else
    echo "[!] No internet connectivity detected. Operating in 100% AIR-GAPPED mode."
fi

# 2. Attempt system package installations (tolerates air-gap)
if [ "$HAS_INTERNET" = true ]; then
    if command -v apt-get >/dev/null 2>&1; then
        echo "[+] Updating apt repositories..."
        $SUDO apt-get update -y || true
        # Distro Python packages first: Ubuntu 23.04+/Debian 12+ refuse system-wide pip installs (PEP 668)
        pkg_install apt \
            ansible python3 python3-pip python3-yaml python3-paramiko \
            python3-passlib python3-cryptography python3-winrm python3-requests-ntlm \
            graphviz sshpass curl tar
    elif command -v dnf >/dev/null 2>&1; then
        echo "[+] Installing packages via dnf..."
        pkg_install dnf \
            ansible-core python3 python3-pip python3-pyyaml python3-paramiko \
            python3-passlib python3-cryptography 'python3dist(pywinrm)' 'python3dist(requests-ntlm)' \
            graphviz sshpass curl tar
    fi
else
    echo "[*] Skipping apt/dnf online mirrors (offline mode). Using pre-installed system tools."
fi

# 3. Make sure the Python that Ansible runs on has the modules BirdHunt needs (ZERO INTERNET REQUIRED).
#    Ubuntu 23.04+ / Debian 12+ mark the system Python "externally managed" (PEP 668) and refuse a
#    plain 'pip install', so distro packages are preferred (step 2) and pip adds only what is missing.
PY="$(ansible --version 2>/dev/null | sed -n 's/^ *python version = .*(\(.*\))$/\1/p' | head -n 1)"
{ [ -n "$PY" ] && [ -x "$PY" ]; } || PY="$(command -v python3 || echo python3)"
REQUIRED_PY_MODULES="yaml:pyyaml paramiko:paramiko passlib:passlib winrm:pywinrm requests_ntlm:requests-ntlm"

missing_py_packages() {
    local entry out=""
    for entry in $REQUIRED_PY_MODULES; do
        "$PY" -c "import ${entry%%:*}" >/dev/null 2>&1 || out="${out} ${entry##*:}"
    done
    echo "${out# }"
}

MISSING_PY="$(missing_py_packages)"
if [ -z "$MISSING_PY" ]; then
    echo "[✓] Python modules for Ansible already present (${PY}): yaml, paramiko, passlib, winrm, requests_ntlm"
else
    echo "[*] Python modules missing for ${PY}: ${MISSING_PY}"
    PIP_ARGS=(--disable-pip-version-check --no-input)
    if [ -d "${WHEELHOUSE}" ]; then
        PIP_ARGS+=(--find-links "${WHEELHOUSE}")
        [ "$HAS_INTERNET" = true ] || PIP_ARGS+=(--no-index)
    fi
    if "$PY" -c 'import os, sys, sysconfig; sys.exit(0 if os.path.isfile(os.path.join(sysconfig.get_path("stdlib"), "EXTERNALLY-MANAGED")) else 1)' >/dev/null 2>&1; then
        echo "    This Python is externally managed (PEP 668): adding only the missing modules with --break-system-packages."
        PIP_ARGS+=(--break-system-packages)
    fi
    if [ ! -d "${WHEELHOUSE}" ] && [ "$HAS_INTERNET" != true ]; then
        echo "[-] No ./wheelhouse/ and no internet, so there is nothing to install from."
    elif ! "$PY" -m pip --version >/dev/null 2>&1; then
        echo "[-] pip is not installed for ${PY} (install python3-pip)."
    else
        # shellcheck disable=SC2086  # the package list is meant to split into words
        "$PY" -m pip install "${PIP_ARGS[@]}" ${MISSING_PY} || echo "[-] pip reported an error (see above)."
    fi
    MISSING_PY="$(missing_py_packages)"
    if [ -z "$MISSING_PY" ]; then
        echo "[✓] Python dependencies installed."
    else
        echo "[-] Still missing: ${MISSING_PY}"
        PROBLEMS+=("Python modules missing for Ansible (${PY}): ${MISSING_PY}")
    fi
fi

# 4. Verify the Ansible Galaxy collections the playbooks use are in ./collections/
REQUIRED_COLLECTIONS="ansible.posix ansible.windows community.crypto community.general community.windows"
MISSING_COLLECTIONS=""
for c in $REQUIRED_COLLECTIONS; do
    [ -d "${COLLECTIONS_DIR}/ansible_collections/${c%%.*}/${c#*.}" ] || MISSING_COLLECTIONS="${MISSING_COLLECTIONS} ${c}"
done
MISSING_COLLECTIONS="${MISSING_COLLECTIONS# }"
if [ -z "$MISSING_COLLECTIONS" ]; then
    echo "[✓] Found pre-packaged Ansible collections in ./collections/:"
    for c in $REQUIRED_COLLECTIONS; do
        ver="$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "${COLLECTIONS_DIR}/ansible_collections/${c%%.*}/${c#*.}/MANIFEST.json" 2>/dev/null | head -n 1)"
        echo "    - ${c}${ver:+ ${ver}}"
    done
elif [ "$HAS_INTERNET" = true ] && command -v ansible-galaxy >/dev/null 2>&1; then
    echo "[+] Downloading missing collections from Ansible Galaxy: ${MISSING_COLLECTIONS}"
    # shellcheck disable=SC2086
    ansible-galaxy collection install -p "${COLLECTIONS_DIR}" ${MISSING_COLLECTIONS} \
        || PROBLEMS+=("Could not install Ansible collections: ${MISSING_COLLECTIONS}")
    give_to_operator "${COLLECTIONS_DIR}"
else
    echo "[!] Warning: collections missing from ./collections/ and no internet available: ${MISSING_COLLECTIONS}"
    PROBLEMS+=("Ansible collections missing from ./collections/: ${MISSING_COLLECTIONS}")
fi

# 5. Verify and reassemble pre-staged agent & tool artifacts
if [ -d "${FILES_DIR}" ]; then
    # Reassemble split chunks if present (< 80MB GitHub limit bypass)
    if [ -f "${FILES_DIR}/MBSetup.exe.part_aa" ] && [ ! -f "${FILES_DIR}/MBSetup.exe" ]; then
        echo "[*] Reassembling MBSetup.exe from chunks..."
        cat "${FILES_DIR}"/MBSetup.exe.part_* > "${FILES_DIR}/MBSetup.exe"
        give_to_operator "${FILES_DIR}/MBSetup.exe"
    fi
    if [ -f "${FILES_DIR}/SysinternalsSuite.zip.part_aa" ] && [ ! -f "${FILES_DIR}/SysinternalsSuite.zip" ]; then
        echo "[*] Reassembling SysinternalsSuite.zip from chunks..."
        cat "${FILES_DIR}"/SysinternalsSuite.zip.part_* > "${FILES_DIR}/SysinternalsSuite.zip"
        give_to_operator "${FILES_DIR}/SysinternalsSuite.zip"
    fi

    FILE_COUNT=$(find "${FILES_DIR}" -type f | wc -l | tr -d ' ')
    echo "[✓] Found ${FILE_COUNT} pre-staged agent and tool files in ./playbooks/files/:"
    ls -lh "${FILES_DIR}" | grep -E '\.(deb|rpm|msi|zip|exe|sh|xml)$' | awk '{print "    - " $9 " (" $5 ")"}'
fi

command -v ansible-playbook >/dev/null 2>&1 || PROBLEMS+=("ansible-playbook is not installed")

# Ubuntu 25.10+ replaces sudo with sudo-rs, whose password prompt Ansible can't answer
if sudo --version 2>/dev/null | head -n 1 | grep -qi 'sudo-rs'; then
    if [ -x /usr/bin/sudo.ws ]; then
        echo "[*] This jumpbox uses sudo-rs. BirdHunt uses /usr/bin/sudo.ws (classic sudo) for Ansible's local become."
    else
        PROBLEMS+=("Only sudo-rs is installed; Ansible can't use it for local become (install the 'sudo' package for /usr/bin/sudo.ws)")
    fi
fi

echo ""
echo "========================================================"
if [ "${#PROBLEMS[@]}" -eq 0 ]; then
    echo "[✓] HATCH COMPLETE! Environment is competition-ready."
else
    echo "[!] HATCH FINISHED WITH ${#PROBLEMS[@]} PROBLEM(S). Fix these before competing:"
    for p in "${PROBLEMS[@]}"; do
        echo "    - ${p}"
    done
fi
echo "========================================================"

# Check if nest.yaml is empty or unpopulated
NEST_FILE="${BASE_DIR}/nest.yaml"
IS_EMPTY=false
if [ ! -f "${NEST_FILE}" ]; then
    IS_EMPTY=true
else
    # Count target hosts in every group but the jumpbox. (A plain "hosts: {}" check called any
    # Linux-only or Windows-only inventory empty and offered to rebuild it, defaulting to yes.)
    NEST_HOSTS="$("$PY" -c 'import sys, yaml
d = yaml.safe_load(open(sys.argv[1])) or {}
g = (d.get("all") or {}).get("children") or {}
print(sum(len((v or {}).get("hosts") or {}) for k, v in g.items() if k != "jumpbox"))' "${NEST_FILE}" 2>/dev/null)"
    case "$NEST_HOSTS" in
        0) IS_EMPTY=true ;;
        ''|*[!0-9]*) grep -q "ansible_host:" "${NEST_FILE}" 2>/dev/null || IS_EMPTY=true ;;
    esac
fi

if [ "$IS_EMPTY" = true ]; then
    echo "[*] Notice: 'nest.yaml' is currently empty."
    if (: </dev/tty) 2>/dev/null; then
        # If the answer can't be read there is no usable terminal, so don't start the wizard
        read -r -p "[?] Would you like to build your inventory now with './lay_egg.sh'? [Y/n]: " BUILD_INV </dev/tty || BUILD_INV="n"
        BUILD_INV="${BUILD_INV:-y}"
        if [[ "${BUILD_INV}" =~ ^[Yy]$ ]]; then
            # Build nest.yaml as the operator, not root: it is written owner-only (0600)
            # and ansible-playbook runs as the operator.
            if [ -f "${BASE_DIR}/SCRIPTS/lay_egg.sh" ]; then
                run_as_operator "${BASE_DIR}/SCRIPTS/lay_egg.sh"
            elif [ -f "${BASE_DIR}/scripts/lay_egg.sh" ]; then
                run_as_operator "${BASE_DIR}/scripts/lay_egg.sh"
            fi
        else
            echo "    Run './lay_egg.sh' whenever you are ready to configure targets."
        fi
    else
        echo "    Run './lay_egg.sh' to configure targets interactively."
    fi
else
    echo "    Run: ansible all -m ping"
fi
