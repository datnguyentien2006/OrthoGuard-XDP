#!/usr/bin/env bash
# OrthoGuard-XDP — Phase 0 read-only host environment probe.
#
# Non-mutating: prints versions/paths/existence only. It installs nothing,
# changes no kernel/network state, loads no BPF program, and runs no
# destructive or interactive sudo command (`sudo -n true` only).
# Missing items are reported as MISSING, never hidden.
#
# Usage (from repo root):  bash scripts/env_probe.sh
# Receipt:                 bash scripts/env_probe.sh > docs/receipts/phase0-env-probe.txt 2>&1

section() {
    printf '\n===== %s =====\n' "$1"
}

cmd_path() {
    if command -v "$1" >/dev/null 2>&1; then
        printf '%s: %s\n' "$1" "$(command -v "$1")"
    else
        printf '%s: MISSING\n' "$1"
    fi
}

# probe_version <label> <cmd...> — print first lines of a version/help probe.
probe_version() {
    label="$1"
    shift
    printf -- '-- %s --\n' "$label"
    if command -v timeout >/dev/null 2>&1; then
        timeout 5 "$@" 2>&1 | head -n 5
    else
        "$@" 2>&1 | head -n 5
    fi
    printf '\n'
}

check_path() {
    if [ -e "$1" ]; then
        printf 'EXISTS: %s\n' "$1"
    else
        printf 'MISSING: %s\n' "$1"
    fi
}

section "probe metadata"
date -u 2>&1 || true
date 2>&1 || true
printf 'hostname: '
hostname 2>&1 || true
printf 'pwd: '
pwd 2>&1 || true
printf 'script (BASH_SOURCE): %s\n' "${BASH_SOURCE[0]:-$0}"
if grep -qi microsoft /proc/version 2>/dev/null; then
    printf 'WSL DETECTED: /proc/version contains "microsoft" — kernel/OS results below are the WSL2 Linux environment, NOT bare-metal Linux.\n'
else
    printf 'WSL: not detected via /proc/version\n'
    check_path /proc/version
fi

section "OS / distro / kernel"
uname -a 2>&1 || true
uname -srm 2>&1 || true
check_path /etc/os-release
if [ -r /etc/os-release ]; then
    cat /etc/os-release 2>&1 || true
fi

section "CPU"
cmd_path nproc
if command -v nproc >/dev/null 2>&1; then
    printf 'nproc: '
    nproc 2>&1 || true
fi
cmd_path lscpu
if command -v lscpu >/dev/null 2>&1; then
    lscpu 2>&1 | head -n 25
else
    printf 'lscpu MISSING; falling back to /proc/cpuinfo (first lines):\n'
    head -n 25 /proc/cpuinfo 2>&1 || true
fi

section "privileges / capabilities"
id 2>&1 || true
groups 2>&1 || printf 'groups: MISSING\n'
printf 'UID=%s EUID=%s\n' "${UID:-?}" "${EUID:-?}"
cmd_path capsh
if command -v capsh >/dev/null 2>&1; then
    printf -- '-- capsh --print (first 30 lines) --\n'
    timeout 5 capsh --print 2>&1 | head -n 30
else
    printf 'capsh: MISSING\n'
fi
cmd_path sudo
if command -v sudo >/dev/null 2>&1; then
    if sudo -n true 2>/dev/null; then
        printf 'sudo -n true: OK (passwordless sudo works non-interactively)\n'
    else
        printf 'sudo -n true: FAILED (no passwordless sudo; do NOT assume sudo will work in Phase 1)\n'
    fi
else
    printf 'sudo: MISSING\n'
fi
printf 'unprivileged_bpf_disabled: '
cat /proc/sys/kernel/unprivileged_bpf_disabled 2>&1 || printf 'unavailable\n'
printf 'perf_event_paranoid: '
cat /proc/sys/kernel/perf_event_paranoid 2>&1 || printf 'unavailable\n'

section "eBPF toolchain"
for tool in clang llc llvm-strip bpftool pkg-config pkgconf; do
    cmd_path "$tool"
done
probe_version "clang --version" clang --version
probe_version "llc --version" llc --version
probe_version "llvm-strip --version" llvm-strip --version
printf -- '-- bpftool version probes --\n'
if command -v bpftool >/dev/null 2>&1; then
    timeout 5 bpftool version 2>&1 | head -n 5
    printf -- '-- bpftool --version --\n'
    timeout 5 bpftool --version 2>&1 | head -n 5
else
    printf 'bpftool: MISSING\n'
fi
printf '\n'
printf -- '-- libbpf via pkg-config --\n'
if command -v pkg-config >/dev/null 2>&1; then
    pkg-config --modversion libbpf 2>&1 || printf 'pkg-config libbpf: MISSING (modversion failed)\n'
elif command -v pkgconf >/dev/null 2>&1; then
    pkgconf --modversion libbpf 2>&1 || printf 'pkgconf libbpf: MISSING (modversion failed)\n'
else
    printf 'pkg-config/pkgconf: MISSING\n'
fi
printf '\n'
check_path /sys/kernel/btf/vmlinux
check_path /usr/include/bpf/bpf_helpers.h
check_path /usr/include/linux/bpf.h

section "networking & testbed tools"
for tool in ip tc nginx openssl curl wrk hey perf taskset; do
    cmd_path "$tool"
done
probe_version "ip -V" ip -V
probe_version "tc -V" tc -V
probe_version "nginx -v" nginx -v
probe_version "openssl version" openssl version
probe_version "curl --version" curl --version
probe_version "wrk --version" wrk --version
printf -- '-- hey (path above; version/help probe) --\n'
if command -v hey >/dev/null 2>&1; then
    timeout 5 hey --version 2>&1 | head -n 5
    timeout 5 hey -h 2>&1 | head -n 5
else
    printf 'hey: MISSING\n'
fi
printf '\n'
probe_version "perf --version" perf --version
probe_version "taskset --version" taskset --version

section "Python toolchain"
cmd_path python3
probe_version "python3 --version" python3 --version
if command -v python3 >/dev/null 2>&1; then
    printf -- '-- python3 packages (numpy sklearn scipy matplotlib scapy bcc) --\n'
    for pkg in numpy sklearn scipy matplotlib scapy bcc; do
        ver=$(python3 -c "import $pkg; print(getattr($pkg, '__version__', '(no __version__)'))" 2>/dev/null) \
            && printf '%s: PRESENT version=%s\n' "$pkg" "$ver" \
            || printf '%s: MISSING (import failed)\n' "$pkg"
    done
else
    printf 'python3: MISSING\n'
fi

section "LaTeX toolchain"
for tool in pdflatex latexmk; do
    cmd_path "$tool"
done
probe_version "pdflatex --version" pdflatex --version
probe_version "latexmk --version" latexmk --version

section "Git"
cmd_path git
probe_version "git --version" git --version
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || printf '.')
repo_root=$(dirname "$script_dir")
printf 'script_dir: %s\n' "$script_dir"
printf 'repo_root (parent of script_dir): %s\n' "$repo_root"
if command -v git >/dev/null 2>&1 && git -C "$repo_root" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    printf 'git repo: YES (inside work tree)\n'
    printf 'toplevel: '
    git -C "$repo_root" rev-parse --show-toplevel 2>&1 || true
    printf 'branch: '
    git -C "$repo_root" symbolic-ref --short HEAD 2>&1 || printf '(detached or no commits)\n'
    printf 'HEAD: '
    git -C "$repo_root" rev-parse HEAD 2>&1 || printf '(no HEAD / no commits yet)\n'
else
    printf 'git repo: NO (not initialized, quoted safe.directory failure, or script not inside a work tree — see README honesty lists)\n'
fi

section "probe complete"
printf 'Probe ran to completion. Exit 0 of this script means the probe PRINTED a full report;\n'
printf 'it does NOT mean every tool above is present. Read every MISSING line above as a Phase 1 prerequisite.\n'
true
