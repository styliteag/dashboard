#!/usr/bin/env python3
"""orbit agent (Linux line, §28) — runs on generic Linux servers and pushes
data to the central dashboard.

Slim line (phase 3 of the split): the firewall-only code (local API relay,
GUI login/proxy, IPsec, pf/firmware collectors, vendor upgrades) lives only
in orbit_agent.py. This file refuses to start on FreeBSD, so a wrong update
push dies fast into the supervisor's probation rollback. The vendored
Checkmk agent does the data collection (§25/DR-10); this file transports
its raw output. Served to device_type=linux instances; on the box it lands
at /usr/local/orbit-agent/orbit_agent.py (supervisor + systemd unchanged).

Dependencies: Python 3.8+ only — no pip packages (stdlib WebSocket client).
Config: /usr/local/etc/orbit-agent.conf (JSON)
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import fcntl
import gzip
import hashlib
import http.client
import ipaddress
import json
import logging
import os
import platform
import pty
import pwd
import random
import re
import shlex
import signal
import shutil
import ssl
import struct
import subprocess
import tempfile
import termios
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

# datetime.UTC landed in Python 3.11; alias timezone.utc so the agent also runs on
# the older Pythons FreeBSD/pfSense may ship (3.8+). Same object on 3.11+.
UTC = timezone.utc

# No external dependencies — the WebSocket client below is pure stdlib (see DR-4
# in docs/agent-architecture.md). This keeps the agent installable on locked-down
# boxes (e.g. pfSense CE) and makes self-update a single-file swap.

__version__ = "4.4.15"

# Ensure OPNsense tools are reachable — daemon(8) starts without /usr/local/sbin in PATH
os.environ["PATH"] = (
    "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:" + os.environ.get("PATH", "")
)

def _path_with_legacy(new: str, legacy: str) -> str:
    """Prefer the new path; fall back to the legacy name so an agent that
    self-updates in place (config/cache files keep their old names) keeps
    working after the opnsense-dash -> orbit rename."""
    if not os.path.exists(new) and os.path.exists(legacy):
        return legacy
    return new


CONFIG_PATH = os.environ.get("AGENT_CONFIG") or _path_with_legacy(
    "/usr/local/etc/orbit-agent.conf", "/usr/local/etc/opnsense-dash-agent.conf"
)

log = logging.getLogger("orbit-agent")


# =============================================================================
# Configuration
# =============================================================================

class Config:
    def __init__(self, path: str = CONFIG_PATH):
        self.path = path
        self.dashboard_url: str = ""  # wss://dashboard.example.com/ws/agent
        self.agent_token: str = ""
        self.agent_id: str = platform.node()
        self.push_interval: int = 30
        self.log_level: str = "INFO"
        # DEV ONLY: skip self-update signature verification. Lets a dev dashboard push
        # an agent with a stale/missing .sig without re-signing. Also settable via the
        # AGENT_INSECURE_SKIP_SIG=1 env var (for a locally-run agent). NEVER in prod.
        self.insecure_skip_sig: bool = False
        # lab only: do not verify the dashboard's TLS certificate (enroll + WebSocket)
        self.insecure_tls: bool = False
        # Enrollment: a one-time code exchanged for an agent_token at first start
        # (so the admin needn't paste the token). enroll_url overrides the URL
        # derived from dashboard_url.
        self.enroll_code: str = ""
        self.enroll_url: str = ""
        self.load()

    def load(self) -> None:
        p = Path(self.path)
        if not p.exists():
            log.warning("config file %s not found, using defaults", self.path)
            return
        data = json.loads(p.read_text())
        self.dashboard_url = data.get("dashboard_url", self.dashboard_url)
        self.agent_token = data.get("agent_token", self.agent_token)
        self.agent_id = data.get("agent_id", self.agent_id)
        self.push_interval = int(data.get("push_interval", self.push_interval))
        self.log_level = data.get("log_level", self.log_level)
        # Relay/GUI keys a pre-split combined config may still contain are
        # simply ignored — the linux line has no local API relay (§28).
        self.insecure_skip_sig = bool(data.get("insecure_skip_sig", self.insecure_skip_sig))
        self.insecure_tls = bool(data.get("insecure_tls", self.insecure_tls))
        self.enroll_code = data.get("enroll_code", self.enroll_code)
        self.enroll_url = data.get("enroll_url", self.enroll_url)


class _AgentState:
    """All mutable module-wide runtime state, in one place.

    Everything the loops share across call boundaries lives here (instead of
    scattered module globals): assignments are plain attribute writes, so no
    function needs a ``global`` statement, and each field is replaced wholesale
    (never mutated in place).
    """

    def __init__(self) -> None:
        # Active config — set in main().
        self.config: Config | None = None
        # Standalone connectivity ping monitors (tunnel-independent), pushed in the
        # same `config_update` frame under "connectivity_monitors". Each entry:
        # {id, name, source, destination, enabled, ping_count}. collect_connectivity
        # pings each enabled one and echoes the dashboard `id` back so the backend
        # check key connectivity:<id> stays stable across renames.
        self.conn_monitors: list[dict] = []
        # Firmware verdict cache + throttle window (see _store_fw_verdict).
        self.fw_verdict: dict = {}
        self.fw_check_ts: float = 0.0
        # Wall-clock time.time() of the last firmware.update trigger. Lets
        # _cmd_upgrade_status tell a *previous* run's leftover progress file
        # (it survives on disk: /conf always, /tmp until reboot) apart from
        # the current run — without this the first poll after "Start update"
        # reads the old ***DONE*** marker and reports an instant "done".
        self.fw_update_ts: float = 0.0
        # Public IPv4/IPv6 cache + throttle window (see collect_external_ip). The
        # box's internet-facing address as reported by an echo service, probed at
        # most every _EXTIP_INTERVAL and cached so every push carries it.
        self.extip_cache: dict = {}
        self.extip_ts: float = 0.0
        # Monotonic start of the last Checkmk run (see collect_checkmk): the script
        # runs on its own clock, at most once per _CHECKMK_INTERVAL.
        self.checkmk_ts: float = 0.0
        # Verdict of the last run, consumed by collect_checkmk_status (unused on
        # the linux line, which registers no checkmk_status section).
        self.checkmk_status: "dict | None" = None
        # Probation healthiness signal — set on the first server frame after a
        # self-update; the watchdog rolls back if it never fires (see §5).
        self.healthy: "asyncio.Event | None" = None


_STATE = _AgentState()

# Build-time drop-in extensions (see tools/build_agent.py). Empty in the open
# build; a downstream build adds collectors/commands as agent/src/linux.d/*.py
# parts that define their collector and append to these — a part is just code,
# no registration API to learn. Applied to the registries below, after all
# parts have run.
_DROPIN_SECTIONS: "list[tuple[str, str]]" = []
_DROPIN_COMMANDS: "dict[str, object]" = {}


# =============================================================================
# Collectors — all local, no HTTP API calls needed
# =============================================================================

# >>> shared:run-helper — generated from agent/src/shared/run-helper.py; edit there, run `just build-agent`
# to orbit_agent.py AND orbit_agent_linux.py — test_agent_split enforces
# byte equality of this block.
def _run(cmd: list[str], timeout: int = 5) -> str:
    """Run a shell command and return stdout."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return ""


# Values that end up in the argv of a root-run tool (ping, tcpdump) come from
# the dashboard. A leading "-" turns such a value into an OPTION (security
# hotfix, test_option_injection.py: `-f` flood ping, tcpdump `-w … -z cmd`).
# Only IP literals and plain names pass; callers also end options with "--".
_PLAIN_ARG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_IFACE_ARG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,31}$")


def _safe_host_arg(value) -> str:
    """``value`` if it is an IP literal or a plain host name, else ""."""
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        pass
    return text if _PLAIN_ARG_RE.match(text) else ""


def _safe_iface_arg(value) -> str:
    """``value`` if it is a plain interface name (no leading "-"), else ""."""
    text = str(value or "").strip()
    return text if _IFACE_ARG_RE.match(text) else ""


def _tcpdump_filter_args(filt: str) -> list:
    """The BPF expression as ONE argument after "--" — never split into argv
    tokens, where its words would be parsed as tcpdump options."""
    return ["--", filt] if filt else []
# <<< shared:run-helper


def detect_platform() -> str:
    """Identify the host: 'opnsense' | 'pfsense' | 'linux' | 'unknown'.

    OPNsense ships /usr/local/opnsense/version/; pfSense marks /etc/platform
    (confirmed on pfSense Plus 26.03). Shared FreeBSD collectors work on both;
    only gateways + firmware diverge (see docs/agent-architecture.md §4).
    Generic Linux servers (§25) are detected by the kernel name — cheapest
    check first, and a FreeBSD firewall can never report Linux.
    """
    if platform.system() == "Linux":
        return "linux"
    for marker in ("/usr/local/opnsense/version/core", "/usr/local/opnsense/version/opnsense"):
        if Path(marker).exists():
            return "opnsense"
    try:
        if "pfsense" in Path("/etc/platform").read_text(errors="replace").lower():
            return "pfsense"
    except OSError:
        pass
    if Path("/usr/local/sbin/pfSense-upgrade").exists():
        return "pfsense"
    return "unknown"


# Pseudo filesystems report no meaningful capacity (or mirror another mount via
# nullfs) — they only inflate the metrics row count, so we drop them.
_PSEUDO_FSTYPES = frozenset({"devfs", "fdescfs", "procfs", "nullfs", "linprocfs", "linsysfs"})


def _zfs_pool(device: str) -> str:
    """Pool name of a ZFS dataset device (``zroot/ROOT/default`` -> ``zroot``)."""
    return device.split("/", 1)[0]


def _disk_pref(row: dict) -> tuple[int, int]:
    """Representative-pick order within a pool: the ``/`` mount wins, then shortest path."""
    mp = row["mountpoint"]
    return (0 if mp == "/" else 1, len(mp))


def _collapse_zfs_pools(rows: list[dict]) -> list[dict]:
    """Collapse each ZFS pool's datasets to one entry. Datasets share the pool's
    free space, so one row per pool suffices — but each dataset's capacity% is its
    own usage over that shared free, so they diverge (a filling ``/var/log`` reads
    high while root reads low). We keep a stable label (the ``/`` mount, else the
    shortest path) but report the pool's *worst* dataset fill, so a separate
    dataset filling up is never masked by a near-empty root. total_mb comes from
    that same worst dataset so pct and size stay a consistent pair. Non-ZFS rows
    pass through unchanged (order preserved; collapsed pools land at the end)."""
    passthrough = [r for r in rows if r["fstype"] != "zfs"]
    rep: dict[str, dict] = {}  # pool -> representative row (drives the label)
    worst: dict[str, dict] = {}  # pool -> dataset row with the highest used_pct
    for row in rows:
        if row["fstype"] != "zfs":
            continue
        pool = _zfs_pool(row["device"])
        if pool not in worst or row["used_pct"] > worst[pool]["used_pct"]:
            worst = {**worst, pool: row}
        if pool not in rep or _disk_pref(row) < _disk_pref(rep[pool]):
            rep = {**rep, pool: row}
    collapsed = [
        {**rep[pool], "used_pct": worst[pool]["used_pct"], "total_mb": worst[pool]["total_mb"]}
        for pool in rep
    ]
    return passthrough + collapsed


def collect_disk() -> list[dict]:
    """Disk usage from ``df -T -k``, minus pseudo filesystems and with each ZFS
    pool collapsed to a single entry (datasets in a pool share free space).
    ``-k`` (not ``-h``) so the size column is machine-parseable — total_mb feeds
    the backend's size-aware disk levels."""
    rows: list[dict] = []
    for line in _run(["df", "-T", "-k"]).splitlines()[1:]:
        parts = line.split()
        if len(parts) < 7 or not parts[5].endswith("%"):
            continue
        if parts[1] in _PSEUDO_FSTYPES:
            continue
        try:
            total_mb = round(int(parts[2]) / 1024.0, 1)  # 1024-blocks column
        except ValueError:
            total_mb = None
        rows.append({
            "device": parts[0],
            "fstype": parts[1],
            "mountpoint": parts[6],
            "used_pct": float(parts[5].rstrip("%")),
            "total_mb": total_mb,
        })
    return [
        {
            "device": r["device"],
            "mountpoint": r["mountpoint"],
            "used_pct": r["used_pct"],
            "total_mb": r["total_mb"],
        }
        for r in _collapse_zfs_pools(rows)
    ]


def _ping_once(source: str, dest: str, count: int) -> dict:
    """Ping ``dest`` from ``source`` (FreeBSD ping). Classify ok / fail / error.

    fail = no reply (the tunnel-not-passing signal); error = the probe could not
    run (bad/unassignable source, unresolvable host) — a misconfiguration, not an
    outage. ``-S`` binds the source; an unowned source fails immediately with no
    loss summary, which we read as error.
    """
    # Option injection guard (security hotfix): dest/source come from the
    # dashboard; a value like "-f" would become a ping option, run as root.
    if not dest or not _safe_host_arg(dest) or (source and not _safe_host_arg(source)):
        return {"ping_state": "error", "ping_loss_pct": None, "ping_rtt_ms": None}
    # Pace packets 0.3s apart (sub-second interval needs root, which the agent has)
    # so a healthy tunnel answers in well under a second instead of the default
    # 1s/packet. The deadline caps the run: all probes are sent within
    # (count-1)*0.3s, so max(count, 2) still leaves >1s of reply slack while a
    # dead target waits out a shorter deadline than the old max(count+1, 3).
    # Flag divergence (§25): FreeBSD deadline/-source are -t/-S; on Linux
    # (iputils) -t is TTL and -S is sndbuf — the equivalents are -w/-I. The
    # loss/rtt summary lines parse identically on both.
    timeout = max(count, 2)
    # iputils flags (§25): -w deadline, -I source (BSD spells these -t/-S —
    # that variant lives in the firewall line).
    cmd = ["ping", "-n", "-i", "0.3", "-c", str(count), "-w", str(timeout)]
    if source:
        cmd += ["-I", source]
    cmd += ["--", dest]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3)
    except (subprocess.TimeoutExpired, OSError):
        return {"ping_state": "error", "ping_loss_pct": None, "ping_rtt_ms": None}
    out = (r.stdout or "") + (r.stderr or "")
    m = re.search(r"([\d.]+)%\s*packet loss", out)
    if m is None:
        # No summary line → the probe never ran (e.g. "bind: Can't assign requested
        # address", "cannot resolve") → misconfiguration.
        return {"ping_state": "error", "ping_loss_pct": None, "ping_rtt_ms": None}
    loss = float(m.group(1))
    rtt: float | None = None
    rm = re.search(r"=\s*[\d.]+/([\d.]+)/", out)  # min/avg/max/stddev → avg
    if rm:
        rtt = float(rm.group(1))
    return {
        "ping_state": "ok" if loss < 100 else "fail",
        "ping_loss_pct": loss,
        "ping_rtt_ms": rtt,
    }


def collect_connectivity() -> list:
    """Run each enabled standalone connectivity monitor concurrently.

    Tunnel-independent source->dest pings (see _STATE.conn_monitors). Returns one result
    per enabled monitor, keyed by the dashboard's stable monitor `id` so the
    backend check key connectivity:<id> survives renames and same-destination
    monitors. Reuses _ping_once (the same probe IPsec monitors use)."""
    monitors = [m for m in _STATE.conn_monitors if m.get("enabled", True)]
    if not monitors:
        return []
    now_iso = datetime.now(UTC).isoformat()
    results = []
    with ThreadPoolExecutor(max_workers=min(8, len(monitors))) as pool:
        futures = {
            pool.submit(
                _ping_once,
                m.get("source", ""),
                m.get("destination", ""),
                int(m.get("ping_count") or 3),
            ): m
            for m in monitors
        }
        for future, m in futures.items():
            try:
                res = future.result()
            except Exception:  # noqa: BLE001 — one bad ping must not sink the push
                res = {"ping_state": "error", "ping_loss_pct": None, "ping_rtt_ms": None}
            results.append({
                "id": m.get("id"),
                "name": m.get("name", ""),
                "source": m.get("source", ""),
                "destination": m.get("destination", ""),
                "ping_state": res.get("ping_state", "error"),
                "ping_rtt_ms": res.get("ping_rtt_ms"),
                "ping_loss_pct": res.get("ping_loss_pct"),
                "ping_ts": now_iso,
                "enabled": True,
            })
    return results


# Full-check throttle: at most every ~12h per boot, with per-box jitter so a
# fleet-wide restart doesn't align every box's next network check.
_FW_CHECK_INTERVAL_S: float = 12 * 3600 + random.randint(0, 3600)


def _store_fw_verdict(
    branch: str,
    known_branches: list,
    upgrade_available: bool,
    latest: str,
    out: str,
    check_failed: bool = False,
    extra: "dict | None" = None,
) -> dict:
    """Cache the firmware verdict + restart the check-interval throttle window.

    Both the periodic push and the manual ``firmware.check`` go through here so a
    just-run check is reflected by the cheap interim pushes (otherwise a throttled
    push would overwrite a fresh manual check with the stale cached verdict).
    """
    _STATE.fw_verdict = {
        "branch": branch,
        "known_branches": known_branches,
        "upgrade_available": upgrade_available,
        "product_latest": latest,
        "update_check_output": out.strip()[:500],
        "check_failed": check_failed,
        # Linux package-update detail (updates_available/security_updates/
        # needs_reboot, §25) rides along; firewalls pass no extra.
        **(extra or {}),
    }
    _STATE.fw_check_ts = time.monotonic()
    return _STATE.fw_verdict


def _read_linux_version() -> str:
    """PRETTY_NAME from /etc/os-release (e.g. 'Ubuntu 26.04 LTS')."""
    try:
        for line in Path("/etc/os-release").read_text(errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return ""


def _apt_update_check() -> "tuple[bool, str, bool, dict]":
    """Pending updates via apt. Returns (upgrade_available, out, check_failed, extra)."""
    refresh = subprocess.run(
        ["apt-get", "update", "-qq"], capture_output=True, text=True, timeout=90
    )
    # `apt list --upgradable` line: "pkg/noble-security 1.2 amd64 [upgradable from: 1.1]"
    out = _run(["sh", "-c", "apt list --upgradable 2>/dev/null"], timeout=60)
    rows = [ln for ln in out.splitlines() if "upgradable from" in ln]
    security = [ln for ln in rows if "-security" in ln.split(None, 1)[0]]
    packages = []
    for ln in rows[:50]:
        parts = ln.split()
        old = ln.rsplit("upgradable from:", 1)[-1].strip(" ]") if "upgradable from:" in ln else ""
        packages.append(
            {
                "name": parts[0].split("/", 1)[0],
                "current": old,
                "new": parts[1] if len(parts) > 1 else "",
            }
        )
    extra = {
        "updates_available": len(rows),
        "security_updates": len(security),
        "needs_reboot": os.path.exists("/var/run/reboot-required"),
        "packages": packages,
    }
    summary = "%d update(s) pending, %d security" % (len(rows), len(security))
    if refresh.returncode != 0:
        summary += " (apt-get update failed: %s)" % (refresh.stderr or "").strip()[:200]
    return len(security) > 0, summary, refresh.returncode != 0, extra


def _dnf_update_check() -> "tuple[bool, str, bool, dict]":
    """Pending updates via dnf. Returns (upgrade_available, out, check_failed, extra)."""
    # rc 100 = updates available, 0 = up to date, anything else = check failed.
    r = subprocess.run(["dnf", "-q", "check-update"], capture_output=True, text=True, timeout=120)
    check_failed = r.returncode not in (0, 100)
    rows = [
        ln.split()
        for ln in r.stdout.splitlines()
        if ln and not ln.startswith((" ", "Obsoleting", "Last metadata"))
    ]
    rows = [p for p in rows if len(p) >= 3]
    sec_out = _run(["sh", "-c", "dnf -q updateinfo list --security 2>/dev/null"], timeout=60)
    security = [ln for ln in sec_out.splitlines() if "/Sec." in ln]
    extra = {
        "updates_available": len(rows),
        "security_updates": len(security),
        "needs_reboot": False,  # RHEL needs-restarting is not reliably present
        "packages": [{"name": p[0], "current": "", "new": p[1]} for p in rows[:50]],
    }
    summary = "%d update(s) pending, %d security" % (len(rows), len(security))
    return len(security) > 0, summary, check_failed, extra


# Serializes the update check on ALL platforms: the push loop's throttled
# collect_firmware and a manual firmware.check command run on different
# threads. Two concurrent apt-get invocations fight over the dpkg lists lock
# (live on ubn1); two concurrent `pkg update` runs pile up on the pkg repo
# lock — live on opn1 after the 26.7 major, where the post-major catalogue
# rebuild made every check slow and the stacked callers grew a 16-process
# convoy behind a dead lock holder.
_FW_CHECK_LOCK = threading.Lock()
# A failed check (apt/dnf/pkg lock held, mirror down) retries after 15 min
# instead of caching the failure for the full ~12h window.
_FW_FAILED_RETRY_S = 900


def _linux_update_check() -> "tuple[bool, str, str, bool, dict]":
    """Pending package updates on a generic Linux node (§25).

    Returns (upgrade_available, latest, out, check_failed, extra).
    ``upgrade_available`` is deliberately security-only: pending security
    updates WARN, routine updates stay OK with a count — a server fleet would
    otherwise be permanently yellow. No supported package manager → the
    verdict is check_failed (never a false green "up to date").
    """
    version = _read_linux_version()
    with _FW_CHECK_LOCK:
        try:
            if shutil.which("apt-get"):
                upgrade_available, out, check_failed, extra = _apt_update_check()
            elif shutil.which("dnf"):
                upgrade_available, out, check_failed, extra = _dnf_update_check()
            else:
                return False, version, "no supported package manager (apt/dnf)", True, {}
        except (subprocess.TimeoutExpired, OSError) as exc:
            return False, version, "update check failed: %s" % exc, True, {}
    return upgrade_available, version, out, check_failed, extra



# A push right after _cmd_firmware_update set fw_update_ts may land before
# apt-get/dnf shows up in the process table; within this window the update
# counts as still starting (no check, which would race it for the dpkg lock).
_PKG_UPDATE_START_GRACE_S = 15.0


def _pkg_manager_running() -> bool:
    """True while apt-get/apt/dpkg/dnf is running (ours or anyone's)."""
    procs = _run(
        ["sh", "-c", "pgrep -x apt-get; pgrep -x apt; pgrep -x dpkg; pgrep -x dnf"], timeout=10
    )
    return bool(procs.strip())


def _expire_verdict_after_update() -> None:
    """Drop the cached verdict once a firmware.update run has finished.

    _cmd_upgrade_status does this only when something polls it (the instance
    page's progress tracking). A bulk "Update" never polls, so without this the
    pre-update "N pending" stayed for the whole ~12h window (lab ubn1
    2026-11-12: 4 libc updates installed, UI kept "4 pending, 4 security").
    Costs one pgrep per push, and only while an update is armed.
    """
    started = _STATE.fw_update_ts
    if not started or time.time() - started < _PKG_UPDATE_START_GRACE_S:
        return
    if _pkg_manager_running():
        return
    _STATE.fw_verdict = {}
    _STATE.fw_check_ts = 0.0
    _STATE.fw_update_ts = 0.0


def collect_firmware() -> dict:
    """Package-update state on every push; network check every ~12h.

    On the linux line "firmware" means pending apt/dnf package updates
    (§25/DR-10): pending security updates WARN, routine updates stay OK with
    a count. Only the cheap /etc/os-release read runs every push; the apt/dnf
    network check is throttled (12h window, 15-min retry after a failure so a
    transient apt/dnf lock or mirror hiccup never pins a WARN for 12h).
    """
    version = _read_linux_version()
    _expire_verdict_after_update()
    now = time.monotonic()
    if _STATE.fw_verdict and now - _STATE.fw_check_ts < _FW_CHECK_INTERVAL_S:
        return {"product_version": version, **_STATE.fw_verdict}

    upgrade_available, latest, out, check_failed, extra = _linux_update_check()
    verdict = _store_fw_verdict(
        "", [], upgrade_available, latest or version, out, check_failed, extra=extra
    )
    if check_failed:
        _STATE.fw_check_ts = time.monotonic() - (_FW_CHECK_INTERVAL_S - _FW_FAILED_RETRY_S)
    return {"product_version": version, **verdict}


def collect_uptime() -> str:
    """Get uptime."""
    out = _run(["uptime"]).strip()
    match = re.search(r"up\s+(.*?),\s+\d+\s+user", out)
    if match:
        return match.group(1).strip()
    return out



def collect_system_info() -> dict:
    """Basic system identification."""
    return {
        "hostname": platform.node(),
        "os": _run(["uname", "-r"]).strip(),
        "platform": detect_platform(),
        "agent_version": __version__,
    }


def collect_ntp() -> dict:
    """NTP sync state via ``ntpq``. ``synced`` is True only once a clock is usable
    (stratum < 16); a freshly-booted box reporting stratum 16 is NOT an error — the
    dashboard check treats unsynced as a soft state, never CRIT.

    Reading association 0 (``rv 0``) is more robust than parsing peer-table tally
    codes. ntpd ships by default on both platforms.
    """
    rv = _run(["ntpq", "-c", "rv 0"], timeout=8)
    stratum = -1
    offset_ms = 0.0
    jitter_ms = 0.0
    m = re.search(r"stratum=(\d+)", rv)
    if m:
        stratum = int(m.group(1))
    m = re.search(r"offset=([-\d.]+)", rv)
    if m:
        offset_ms = float(m.group(1))
    m = re.search(r"sys_jitter=([-\d.]+)", rv)
    if m:
        jitter_ms = float(m.group(1))
    peer = ""
    for line in _run(["ntpq", "-pn"], timeout=8).splitlines():
        if line.startswith("*"):  # '*' tally = the currently selected sys.peer
            fields = line[1:].split()
            peer = fields[0] if fields else ""
            break
    return {
        "synced": 0 <= stratum < 16,
        "stratum": stratum,
        "offset_ms": round(offset_ms, 3),
        "jitter_ms": round(jitter_ms, 3),
        "peer": peer,
    }


_LOG_INTERVAL = 3600  # collect at most hourly
_LOG_TOTAL_CAP = 1_000_000  # ~1 MB across all logs per snapshot
_LOG_PER_FILE = 250_000  # per-log byte cap
_last_log_ts = [0.0]  # monotonic time of the last collection (mutable holder)



def _collect_logfiles_linux() -> list:
    """Linux log snapshot (§25): journald first, classic /var/log as fallback.

    journald delivers severity via the priority filter (no regex calibration):
    ``journal-err`` = prio 0..3, ``journal-warn`` = prio 4 only, plus an auth
    slice (sshd/sudo) and dmesg. systemd-less hosts fall back to the classic
    files. Same shape ({name, content}) and byte caps as the firewall sources;
    per-item try/except so one bad source never drops the rest.
    """
    out: list = []
    total = 0
    if shutil.which("journalctl"):
        sources = (
            ("journal-err", "journalctl --no-pager -q -p 3 -n 400 --since '-24 hours'"),
            ("journal-warn", "journalctl --no-pager -q -p 4..4 -n 400 --since '-24 hours'"),
            ("auth", "journalctl --no-pager -q -t sshd -t sudo -n 200 --since '-24 hours'"),
        )
    else:
        sources = tuple(
            (name, "tail -c %d %s" % (_LOG_PER_FILE, path))
            for name, path in (
                ("syslog", "/var/log/syslog"),
                ("messages", "/var/log/messages"),
                ("auth", "/var/log/auth.log"),
                ("secure", "/var/log/secure"),
                ("kern", "/var/log/kern.log"),
            )
            if os.path.exists(path)
        )
    extras = (("dmesg", "dmesg 2>/dev/null | tail -n 200"),)
    for name, cmd in sources + extras:
        if total >= _LOG_TOTAL_CAP:
            break
        try:
            budget = min(_LOG_PER_FILE, _LOG_TOTAL_CAP - total)
            content = _run(["sh", "-c", cmd + " 2>/dev/null"], timeout=15)[:budget]
        except Exception:
            continue
        if content:
            out.append({"name": name, "content": content})
            total += len(content)
    return out


def collect_logfiles() -> list:
    """Tail important logs (≈1 MB total) for AI analysis, at most hourly.

    Returns ``[]`` between hourly ticks so the common push stays small.
    Gate sentinels in ``_last_log_ts[0]``: 0.0 = fresh start (jitter the first
    collection), -1.0 = collect NOW (refresh.full), else the last-run time."""
    now = time.monotonic()
    if _last_log_ts[0] == 0.0:
        # De-synchronize the fleet: after an update-all every agent restarts
        # within seconds, and without jitter every hourly log push then lands
        # in the same minute forever (prod slow_push clusters, 2026-07-11).
        # First push happens 0-10 min after start, hourly from there.
        _last_log_ts[0] = now - _LOG_INTERVAL + random.uniform(0, 600)
        return []
    if _last_log_ts[0] > 0 and (now - _last_log_ts[0]) < _LOG_INTERVAL:
        return []
    out = _collect_logfiles_linux()
    _last_log_ts[0] = now
    return out


# --- Checkmk-agent bridge (generic Linux nodes; §25/DR-10) -------------------
# On linux a Checkmk agent script does the data collection; orbit_agent only
# transports its raw output. Parsing lives in the backend, so evaluating a
# new Checkmk section never needs an agent rollout.

# Where checkmk.update deploys/refreshes our managed copy (a distro-installed
# /usr/bin/check_mk_agent is never touched). Next to the agent itself, which
# is /usr/local/orbit-agent on a stock install; TrueNAS SCALE keeps the agent
# on a data pool, because /usr is read-only there.
_CHECKMK_DEPLOY_PATH = os.path.join(
    os.path.dirname(os.environ.get("AGENT_SELF_PATH") or os.path.abspath(__file__)),
    "check_mk_agent.linux",
)

# An agent the host has installed wins (distro package, or the one a
# monitoring server rolled out): the host then runs one version of the
# script, the one its plugins belong to. Our vendored copy is the fallback.
_CHECKMK_CANDIDATES = (
    "/usr/bin/check_mk_agent",  # distro package (checkmk-agent)
    "/usr/local/bin/check_mk_agent",
    _CHECKMK_DEPLOY_PATH,  # deployed alongside the agent
)
_CHECKMK_PLATFORMS = ("linux",)
# The dashboard reads the linux node's values from the output (§25).
_CHECKMK_TRANSPORT_ONLY = False


def _checkmk_argv(script: str) -> list:
    return [script]


def _checkmk_wanted() -> bool:
    return True  # the script IS the linux node's telemetry


def _checkmk_failure(rc: int, raw: bytes) -> str | None:
    # Any output counts on linux (an installed agent may exit non-zero with
    # valid sections); a broken one shows as missing values on the dashboard.
    return None


# >>> shared:checkmk — generated from agent/src/shared/checkmk.py; edit there, run `just build-agent`
# --- Checkmk-agent bridge, shared by both lines (§25/DR-10) ------------------
# The agent runs a Checkmk agent script and ships its raw output; parsing (or
# forwarding) is the dashboard's job. Each line defines, before this block:
#   _CHECKMK_PLATFORMS     platforms this line runs the script on
#   _CHECKMK_DEPLOY_PATH   where checkmk.update writes our signed copy
#   _CHECKMK_CANDIDATES    scripts to try, first usable wins
#   _CHECKMK_TRANSPORT_ONLY  True = the dashboard must not read values from
#                          the output (it only forwards it)
#   _checkmk_argv(path)    how to start the script
#   _checkmk_wanted()      whether to run at all right now
#   _checkmk_failure(rc, raw)  why a finished run does not count, or None
_CHECKMK_TIMEOUT = 30  # stock sections finish in ~1-3s; local plugins get headroom
_CHECKMK_MAX = 2_000_000  # raw cap — a runaway plugin must not blow the WS frame
# Own clock (not every push): the script runs at most once per interval and the
# payload says so, so the dashboard (and anything it forwards the output to) knows
# when the next one is due. A push in between ships no output; the dashboard keeps
# the last run's sections until then.
_CHECKMK_INTERVAL = 60
# status.refresh runs collect_all in an executor thread next to the push loop; a
# second run must never start while one is going.
_CHECKMK_LOCK = threading.Lock()
_CHECKMK_SECTION_RE = re.compile(rb"^<<<[^<>\n]+>>>\r?$", re.M)


def _checkmk_script() -> str | None:
    """Path of the first usable Checkmk agent script, or None."""
    for path in _CHECKMK_CANDIDATES:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def _checkmk_script_sha() -> str:
    """sha256 of our managed Checkmk script ('' when absent / other platform).

    Always the managed copy, also while an installed agent is the one that
    runs: the backend compares this with the script it serves and pushes
    checkmk.update on a difference, so an installed agent's sha would make
    it push on every connect.
    """
    if detect_platform() not in _CHECKMK_PLATFORMS:
        return ""
    try:
        with open(_CHECKMK_DEPLOY_PATH, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return ""


def _cmd_checkmk_update(params: dict) -> dict:
    """Deploy/refresh the vendored Checkmk agent script (§25/DR-10).

    Root-executed code from the server — same trust chain as agent.update:
    the sha256 must match AND the Ed25519 signature must verify against the
    baked _UPDATE_PUBKEY (dev skip only via the explicit opt-ins), BEFORE
    anything is written. Writes atomically (tmp + rename) so a crashed deploy
    never leaves a torn script.
    """
    if detect_platform() not in _CHECKMK_PLATFORMS:
        return {"success": False, "output": "checkmk deploy is not supported on this platform"}
    try:
        code = base64.b64decode(params.get("code", ""), validate=True)
    except (ValueError, TypeError):
        return {"success": False, "output": "invalid code encoding"}
    if not code:
        return {"success": False, "output": "empty code"}
    sha = hashlib.sha256(code).hexdigest()
    if sha != (params.get("sha256") or "").lower():
        return {"success": False, "output": "sha256 mismatch"}
    if not _skip_sig_check() and not _signature_ok(code, params.get("signature", "")):
        return {"success": False, "output": "signature verification failed"}
    directory = os.path.dirname(_CHECKMK_DEPLOY_PATH)
    try:
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".checkmk-")
        with os.fdopen(fd, "wb") as f:
            f.write(code)
        os.chmod(tmp, 0o755)
        os.replace(tmp, _CHECKMK_DEPLOY_PATH)
    except OSError as exc:
        return {"success": False, "output": "write failed: %s" % exc}
    return {"success": True, "output": "check_mk_agent deployed (%s)" % sha[:12], "sha256": sha}


def collect_checkmk() -> dict:
    """Raw Checkmk-agent output for the dashboard (section ``checkmk_raw``).

    Pure transport (DR-10): run the Checkmk agent script, ship stdout as
    gzip+base64. Other platform / not wanted / no script / failure / empty /
    oversize → {} so the backend never sees a checkmk_raw section and emits no
    checks (absent data must never alarm). Oversize output is dropped, not
    truncated — a cut section boundary would parse as garbage.

    Runs at most once per _CHECKMK_INTERVAL and never twice at the same time;
    a push in between gets {} (the dashboard carries the last run's sections).
    Every run leaves its verdict in _STATE.checkmk_status (collect_checkmk_status).
    """
    if detect_platform() not in _CHECKMK_PLATFORMS or not _checkmk_wanted():
        return {}
    if not _CHECKMK_LOCK.acquire(blocking=False):
        return {}  # a run is still going (status.refresh next to the push loop)
    try:
        now = time.monotonic()
        if _STATE.checkmk_ts and now - _STATE.checkmk_ts < _CHECKMK_INTERVAL:
            return {}
        _STATE.checkmk_ts = now
        payload, status = _run_checkmk()
        _STATE.checkmk_status = status
        return payload
    finally:
        _CHECKMK_LOCK.release()


def collect_checkmk_status() -> dict:
    """Verdict of the run of this cycle (section ``checkmk_status``), else {}:
    {"ok", "reason", "sections", "interval"} — a reason in a few words, never
    the output."""
    status, _STATE.checkmk_status = _STATE.checkmk_status, None
    return dict(status) if status else {}


def _checkmk_status(ok: bool, reason: str = "", sections: int = 0) -> dict:
    return {"ok": ok, "reason": reason, "sections": sections, "interval": _CHECKMK_INTERVAL}


def _checkmk_sections(raw: bytes) -> int:
    """Number of section headers (<<<name>>>; piggyback <<<<host>>>> not counted)."""
    return len(_CHECKMK_SECTION_RE.findall(raw))


def _checkmk_exec(argv: list) -> tuple:
    """(exit code, stdout) of the script; raises subprocess.TimeoutExpired.

    Own process group, killed whole on timeout: the script's pipelines and
    subshells must not outlive it."""
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        out, _err = proc.communicate(timeout=_CHECKMK_TIMEOUT)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        raise
    return proc.returncode, out or b""


def _run_checkmk() -> tuple:
    """One run of the Checkmk script → (checkmk_raw payload or {}, status)."""
    script = _checkmk_script()
    if script is None:
        return {}, _checkmk_status(False, "script missing")
    try:
        rc, raw = _checkmk_exec(_checkmk_argv(script))
    except subprocess.TimeoutExpired:
        return {}, _checkmk_status(False, "timed out after %d s" % _CHECKMK_TIMEOUT)
    except OSError:
        return {}, _checkmk_status(False, "could not start the script")
    if not raw:
        return {}, _checkmk_status(False, "no output")
    if len(raw) > _CHECKMK_MAX:
        log.warning("checkmk output skipped: %d bytes exceeds cap", len(raw))
        return {}, _checkmk_status(False, "output larger than 2 MB")
    sections = _checkmk_sections(raw)
    failure = _checkmk_failure(rc, raw)
    if failure:
        return {}, _checkmk_status(False, failure, sections)
    payload = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size": len(raw),
        "output_gz_b64": base64.b64encode(gzip.compress(raw)).decode(),
        "interval": _CHECKMK_INTERVAL,
    }
    if _CHECKMK_TRANSPORT_ONLY:
        payload["transport_only"] = True
    return payload, _checkmk_status(True, "", sections)
# <<< shared:checkmk


# Public-IP discovery. The box's own interfaces only show its *local* WAN address
# (an RFC1918 lease when the box sits behind upstream/carrier NAT), so the real
# internet-facing address has to come from an outside echo. ipify exposes
# family-pinned hostnames (api = A-only, api6 = AAAA-only), so one call yields a
# clean IPv4 and the other a clean IPv6 with no address-family guessing. This is
# the ONLY collector that reaches a third party; kept to verified HTTPS + a short
# timeout. NAT detection itself is derived backend-side (compare this against the
# box's interface addresses / the source IP the hub saw on connect).
_EXTIP_INTERVAL = 900  # re-probe at most every 15 min — the public IP rarely moves
_EXTIP_V4_URL = "https://api.ipify.org"
_EXTIP_V6_URL = "https://api6.ipify.org"


def _probe_public_ip(url: str, want_version: int) -> str | None:
    """Fetch the box's public IP from an echo service, or None on any failure.

    Validates the body is a bare IP address of the expected family, so a captive
    portal / HTML error page can never be mistaken for an address."""
    try:
        status, _headers, body = _http_request(url, "GET", {}, None, timeout=5)
        if status != 200:
            return None
        ip = ipaddress.ip_address(body.decode("ascii", "ignore").strip())
        return str(ip) if ip.version == want_version else None
    except Exception:  # noqa: BLE001 — unreachable / timeout / non-IP body = no result
        return None


def collect_external_ip() -> dict:
    """The box's public IPv4/IPv6 as seen from the internet (ipify echo).

    Throttled to _EXTIP_INTERVAL and cached so every push carries the last known
    value — probing on each ~30s cycle would hammer the echo service and add
    latency to the common push. Each family is probed independently, so a box
    with no IPv6 route still reports its IPv4. A probe that fails keeps the
    previous value for that family: the public IP is sticky, and a transient
    timeout must not blank it (the backend truthy-guards an all-empty section on
    top of this). Returns a fresh dict so the cached one is never mutated."""
    now = time.monotonic()
    if _STATE.extip_ts and (now - _STATE.extip_ts) < _EXTIP_INTERVAL:
        return dict(_STATE.extip_cache)
    prev = _STATE.extip_cache
    result = {
        "ipv4": _probe_public_ip(_EXTIP_V4_URL, 4) or prev.get("ipv4"),
        "ipv6": _probe_public_ip(_EXTIP_V6_URL, 6) or prev.get("ipv6"),
        "checked_at": datetime.now(UTC).isoformat(),
    }
    _STATE.extip_cache = result
    _STATE.extip_ts = now
    return dict(result)


def _timed(timings: dict, name: str, fn, *args):
    """Run ``fn(*args)``, record its wall-clock milliseconds in ``timings[name]``,
    return its result. ``finally`` records even on error, and the exception still
    propagates — so a failing collector skips the whole cycle exactly as before,
    the timing is just extra bookkeeping. ``time.monotonic`` is 3.3+ (3.8-safe)."""
    t0 = time.monotonic()
    try:
        return fn(*args)
    finally:
        timings[name] = round((time.monotonic() - t0) * 1000, 1)


# Snapshot sections in push order: (key, collector function name). Every collector
# is a zero-arg callable; its result lands under `key` in the metrics frame. A
# raising collector aborts the whole cycle (caught in _push_loop) — same as before.
# Names, not function references: collect_all resolves them via globals() at call
# time so monkeypatching a collector on the module (as the tests do) still works.
# Linux line (§28): native collectors cover only what is generic on a Linux
# server — the vendored Checkmk agent delivers the actual system telemetry
# (checkmk_raw, §25/DR-10). Firewall-only sections live in orbit_agent.py.
# (no drop-in parts in agent/src/linux.d/)
_SNAPSHOT_SECTIONS = (
    ("system", "collect_system_info"),
    ("uptime", "collect_uptime"),
    ("disks", "collect_disk"),
    ("ntp", "collect_ntp"),
    ("external_ip", "collect_external_ip"),
    ("connectivity", "collect_connectivity"),
    ("firmware", "collect_firmware"),
    ("logfiles", "collect_logfiles"),
    ("checkmk_raw", "collect_checkmk"),
) + tuple(_DROPIN_SECTIONS)


def collect_all() -> dict:
    """Full snapshot of this Linux node.

    Also records how long collection took overall (``collect_ms``) and per section
    (``section_ms``, milliseconds) so the dashboard can flag a slow-but-alive agent
    before it goes silent — a degrading collector (e.g. cert enumeration ballooning)
    shows up as rising time here first."""
    section_ms: dict = {}
    t0 = time.monotonic()
    snapshot: dict = {"ts": datetime.now(UTC).isoformat()}
    for key, fn_name in _SNAPSHOT_SECTIONS:
        snapshot[key] = _timed(section_ms, key, globals()[fn_name])
    snapshot["collect_ms"] = round((time.monotonic() - t0) * 1000, 1)
    snapshot["section_ms"] = section_ms
    return snapshot


# =============================================================================
# Shared root-file helpers (used by enrollment, uninstall and capture paths)
# =============================================================================


def _write_private(path: Path, data: str) -> None:
    """Write a secret file mode 0600 from creation — no world-readable window.

    `Path.write_text` creates with the process umask (0644 under root's default),
    leaving a window before any chmod where a local non-root process could read an
    admin credential. Open O_CREAT with 0600 and fchmod to enforce it on a
    pre-existing file too; a failure to lock perms must raise, not be swallowed.
    """
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, data.encode())
    finally:
        os.close(fd)


def _write_root_script(content: str, suffix: str) -> str:
    """Write a root-executed helper script to a fresh, unpredictable /tmp file.

    Returns the path. ``mkstemp`` creates with O_CREAT|O_EXCL and a random name
    (mode 0600), so a local unprivileged user cannot pre-plant a symlink at a
    predictable path and redirect the root write/exec — FreeBSD has no
    ``fs.protected_symlinks`` equivalent, so a fixed /tmp name would be vulnerable.
    """
    fd, path = tempfile.mkstemp(prefix="orbit-", suffix=suffix, dir="/tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise
    return path



def _http_request(
    url: str,
    method: str,
    headers: dict,
    body: bytes | None,
    timeout: int,
    *,
    verify: bool = True,
) -> tuple[int, list[tuple[str, str]], bytes]:
    """One HTTP(S) request.

    HTTPS verifies the server certificate by default. ``verify=False`` is ONLY for
    the box's own self-signed loopback API (127.0.0.1) where there is no CA to check
    against — never for a remote endpoint, whose secrets would then be exposed to an
    on-path attacker (cf. the verified WebSocket in ``ws_connect``).
    """
    parts = urlsplit(url)
    host = parts.hostname or "127.0.0.1"
    if parts.scheme == "http":
        conn: http.client.HTTPConnection = http.client.HTTPConnection(
            host, parts.port or 80, timeout=timeout
        )
    else:
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, parts.port or 443, timeout=timeout, context=ctx)
    try:
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        conn.request(method, path or "/", body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, resp.getheaders(), data
    finally:
        conn.close()




def _cmd_ping_test(params: dict) -> dict:
    # One-shot ping the dashboard runs from a config dialog BEFORE saving a
    # monitor, so the user can see whether the source/destination work. Shared
    # by the IPsec Phase-2 and the standalone connectivity dialogs.
    source = params.get("source", "")
    dest = params.get("destination", "")
    count = int(params.get("ping_count", 3) or 3)
    res = _ping_once(source, dest, count)
    state = res.get("ping_state")
    if state == "ok":
        msg = (
            f"reply from {dest}: {res.get('ping_rtt_ms')} ms avg, "
            f"{res.get('ping_loss_pct')}% loss"
        )
    elif state == "fail":
        msg = f"no reply from {dest} (100% loss) — host down or path blocked?"
    else:
        msg = "ping could not run — check the source IP (must be owned by this box) and routing"
    return {
        "success": state == "ok",
        "ping_state": state,
        "ping_rtt_ms": res.get("ping_rtt_ms"),
        "ping_loss_pct": res.get("ping_loss_pct"),
        "output": msg,
    }



def _cmd_firmware_check(params: dict) -> dict:
    """Manual "Check now": always a fresh apt/dnf check, serialized against the
    push loop's throttled collect_firmware via _FW_CHECK_LOCK (inside
    _linux_update_check) so the two never race a package-manager lock."""
    upgrade_available, latest, out, check_failed, extra = _linux_update_check()
    verdict = _store_fw_verdict("", [], upgrade_available, latest, out, check_failed, extra=extra)
    return {
        "success": True,
        "output": verdict["update_check_output"],
        "product_version": latest,
        "product_latest": verdict["product_latest"],
        "upgrade_available": verdict["upgrade_available"],
        "branch": "",
        "known_branches": [],
        "check_failed": verdict["check_failed"],
        "updates_available": extra.get("updates_available", 0),
        "security_updates": extra.get("security_updates", 0),
        "needs_reboot": extra.get("needs_reboot", False),
    }



# Refuse to start a vendor update below this much free space on /. The
# updaters die SILENTLY on a full disk (their output goes to DEVNULL): pf2
# 2026-07-16, a 960 MB pool with 5.6 MB free — pkg exited mid-fetch without
# a single error line and the dashboard showed a successful start.
_FW_UPDATE_MIN_FREE_MB = 512


def _root_free_mb() -> int:
    """Free space on / in MB (-1 when statvfs is unavailable)."""
    try:
        st = os.statvfs("/")
        return int(st.f_bavail * st.f_frsize // (1024 * 1024))
    except OSError:
        return -1


def _fw_space_error() -> "dict | None":
    """Non-None error result when / is too full for a vendor update to survive."""
    free_mb = _root_free_mb()
    if 0 <= free_mb < _FW_UPDATE_MIN_FREE_MB:
        return {
            "success": False,
            "output": "insufficient disk space: %d MB free on /, need at least %d MB"
            % (free_mb, _FW_UPDATE_MIN_FREE_MB),
        }
    return None


def _cmd_firmware_update(params: dict) -> dict:
    # Non-blocking: start the package upgrade in background. A linux server is
    # deliberately NEVER auto-rebooted — the needs_reboot flag surfaces it.
    space_err = _fw_space_error()
    if space_err:
        return space_err
    env = None
    if shutil.which("apt-get"):
        # dist-upgrade, not upgrade: a kernel update (linux-image-generic)
        # pulls a NEW versioned image package as a dependency — plain
        # upgrade keeps it back forever and the pending count never
        # reaches zero. Same release, no do-release-upgrade semantics.
        cmd = [
            "apt-get",
            "-y",
            "-o", "Dpkg::Options::=--force-confdef",
            "-o", "Dpkg::Options::=--force-confold",
            "dist-upgrade",
        ]
        env = dict(os.environ)
        env["DEBIAN_FRONTEND"] = "noninteractive"
    elif shutil.which("dnf"):
        cmd = ["dnf", "-y", "upgrade"]
    else:
        return {"success": False, "output": "no supported package manager (apt/dnf)"}
    _STATE.fw_update_ts = time.time()
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    return {"success": True, "output": "package upgrade started (no automatic reboot)"}


def _cmd_firmware_upgrade(params: dict) -> dict:
    # Vendor series/major upgrades are a firewall concept (OPNsense/pfSense
    # trains) — a linux server has no equivalent here.
    return {"success": False, "output": "series upgrade is only supported on opnsense/pfsense"}


def _cmd_upgrade_status(params: dict) -> dict:
    """Progress of a background package upgrade: "running" while apt/dpkg/dnf
    processes exist, else "done" — with the dpkg (or dnf) log tail as the
    visible log. On done the update-check throttle is re-armed so the next
    push reports fresh pending counts instead of the pre-upgrade verdict."""
    running = _pkg_manager_running()
    tail = _run(
        [
            "sh",
            "-c",
            "tail -n 20 /var/log/dpkg.log 2>/dev/null || tail -n 20 /var/log/dnf.rpm.log",
        ],
        timeout=10,
    )
    if not running:
        # Drop the cached verdict entirely — resetting only fw_check_ts to 0
        # does NOT expire the cache on a box with uptime < the 12h interval
        # (time.monotonic() starts near 0 at boot, so now-0 < interval).
        _STATE.fw_verdict = {}
        _STATE.fw_check_ts = 0.0
        _STATE.fw_update_ts = 0.0
    return {
        "success": True,
        "status": "running" if running else "done",
        "log": tail.splitlines()[-20:],
    }



def _cmd_reboot(params: dict) -> dict:
    subprocess.Popen(["shutdown", "-r", "+1"], stdout=subprocess.DEVNULL)
    return {"success": True, "output": "reboot scheduled in 1 minute"}



def _cmd_ping(params: dict) -> dict:
    return {"success": True, "output": "pong", "agent_version": __version__}


def _cmd_packet_capture(params: dict) -> dict:
    """Run a bounded tcpdump on the specified interface and return the pcap.

    Does **not** rely on external `timeout` binary (not always present on OPNsense/pfSense).
    Enforces time + byte limits in Python using non-blocking reads + select so the
    handler always returns promptly.
    """
    iface = _safe_iface_arg(str(params.get("interface") or "").strip() or "em0")
    if not iface:
        return {"success": False, "output": "invalid interface name"}
    filt = str(params.get("filter") or "").strip()
    max_sec = max(1, min(int(params.get("max_seconds", 30) or 30), 600))
    max_b = max(1024, min(int(params.get("max_bytes", 1_000_000) or 1_000_000), 20_000_000))

    cmd: list[str] = ["tcpdump", "-i", iface, "-s", "0", "-w", "-"]
    user_filt = (filt or "").strip()
    agent_excl = _agent_ws_exclude_bpf()
    if user_filt and agent_excl:
        final_filt = f"({user_filt}) and {agent_excl}"
    elif user_filt:
        final_filt = user_filt
    elif agent_excl:
        final_filt = agent_excl
    else:
        final_filt = ""
    cmd += _tcpdump_filter_args(final_filt)

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError:
        return {"success": False, "output": "tcpdump not found in PATH"}

    data = bytearray()
    start = time.monotonic()
    stderr = ""

    try:
        # Make stdout non-blocking so we can check time limit even on quiet interfaces
        import fcntl, select, os as _os  # local to avoid top-level noise
        fd = proc.stdout.fileno()
        fl = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, fl | _os.O_NONBLOCK)

        while True:
            # Hard time limit check
            if time.monotonic() - start > max_sec:
                proc.terminate()
                break
            if len(data) >= max_b:
                proc.terminate()
                break

            # Wait up to 0.5s for data or time to re-check
            r, _, _ = select.select([proc.stdout], [], [], 0.5)
            if r:
                try:
                    chunk = proc.stdout.read(8192) or b""
                except BlockingIOError:
                    chunk = b""
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) >= max_b:
                    proc.terminate()
                    break
            # else: no data this interval, loop will recheck time

        # Graceful wait + force kill
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=1)
            except Exception:
                pass

        if proc.stderr:
            try:
                stderr = proc.stderr.read().decode("utf-8", errors="replace")[:400]
            except Exception:
                pass

        pcap = bytes(data[:max_b])
        return {
            "success": True,
            "pcap_b64": base64.b64encode(pcap).decode("ascii"),
            "bytes": len(pcap),
            "truncated": len(data) > max_b or (time.monotonic() - start > max_sec),
            "interface": iface,
            "filter": filt,
            "max_seconds": max_sec,
            "max_bytes": max_b,
            "stderr": stderr,
        }
    except Exception as exc:  # noqa: BLE001
        try:
            proc.kill()
        except Exception:
            pass
        return {"success": False, "output": str(exc)[:300]}
    finally:
        # Ensure process is dead
        with contextlib.suppress(Exception):
            proc.terminate()
            proc.wait(timeout=1)



_COMMANDS = {
    "connectivity.ping_test": _cmd_ping_test,
    "firmware.check": _cmd_firmware_check,
    "firmware.update": _cmd_firmware_update,
    # Kept as an explicit refusal (not an unknown-command error) so an
    # accidental firewall-style call gets a readable answer.
    "firmware.upgrade": _cmd_firmware_upgrade,
    "reboot": _cmd_reboot,
    "checkmk.update": _cmd_checkmk_update,
    "firmware.upgrade_status": _cmd_upgrade_status,
    "ping": _cmd_ping,
    "packet_capture": _cmd_packet_capture,
}
_COMMANDS.update(_DROPIN_COMMANDS)


def execute_command(action: str, params: dict) -> dict:
    """Execute a command received from the dashboard."""
    log.info("executing command: %s", action)
    handler = _COMMANDS.get(action)
    if handler is None:
        return {"success": False, "output": f"unknown action: {action}"}
    return handler(params)


# =============================================================================
# WebSocket client (stdlib RFC 6455 — no external dependency, see DR-4)
# =============================================================================

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

_OP_CONT = 0x0
_OP_TEXT = 0x1
_OP_BINARY = 0x2
_OP_CLOSE = 0x8
_OP_PING = 0x9
_OP_PONG = 0xA

# Dead-peer detection: send a ping every _PING_INTERVAL; if nothing at all has
# arrived (not even a pong) for _RECV_TIMEOUT, the peer is gone (e.g. backend
# restart / half-open TCP) — treat the connection as dead and reconnect. Without
# this the agent can hang forever on a silently-dead socket.
_PING_INTERVAL = 20
_RECV_TIMEOUT = 60


# >>> shared:ws-client — generated from agent/src/shared/ws-client.py; edit there, run `just build-agent`
# to orbit_agent.py AND orbit_agent_linux.py — test_agent_split enforces
# byte equality of this block.
class WSError(Exception):
    """Raised on handshake failure or when the connection is closed."""


def _ws_accept_key(key: str) -> str:
    """Compute the server's Sec-WebSocket-Accept for a client key (RFC 6455 §1.3)."""
    digest = hashlib.sha1((key + _WS_GUID).encode()).digest()
    return base64.b64encode(digest).decode()


def _encode_frame(opcode: int, payload: bytes) -> bytes:
    """Encode a single client frame: FIN=1, masked (clients MUST mask, §5.3)."""
    header = bytearray([0x80 | (opcode & 0x0F)])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header += struct.pack("!H", length)
    else:
        header.append(0x80 | 127)
        header += struct.pack("!Q", length)
    mask = os.urandom(4)
    header += mask
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return bytes(header) + masked


async def _read_frame(reader: asyncio.StreamReader) -> tuple[bool, int, bytes]:
    """Read one server frame → (fin, opcode, payload). Server frames are unmasked (§5.1)."""
    b0, b1 = await reader.readexactly(2)
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", await reader.readexactly(8))
    mask = await reader.readexactly(4) if masked else b""
    payload = await reader.readexactly(length) if length else b""
    if masked and payload:
        payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return fin, opcode, payload


class WebSocket:
    """Minimal asyncio WebSocket client: text frames, ping/pong, close, and
    reassembly of fragmented messages. Concurrent senders are serialized so
    frames never interleave."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, max_size: int):
        self._reader = reader
        self._writer = writer
        self._max_size = max_size
        self._send_lock = asyncio.Lock()
        self._closed = False
        self._last_recv = time.monotonic()  # for dead-peer detection

    def stale_seconds(self) -> float:
        """Seconds since the last frame of any kind arrived from the peer."""
        return time.monotonic() - self._last_recv

    async def _send_frame(self, opcode: int, payload: bytes) -> None:
        async with self._send_lock:
            self._writer.write(_encode_frame(opcode, payload))
            await self._writer.drain()

    async def send(self, text: str) -> None:
        await self._send_frame(_OP_TEXT, text.encode())

    async def ping(self, payload: bytes = b"") -> None:
        await self._send_frame(_OP_PING, payload)

    async def recv(self) -> str:
        """Return the next text message, transparently answering pings and
        reassembling fragments. Raises WSError when the peer closes."""
        buffer = bytearray()
        msg_opcode: int | None = None
        while True:
            fin, opcode, payload = await _read_frame(self._reader)
            self._last_recv = time.monotonic()
            if opcode == _OP_PING:
                await self._send_frame(_OP_PONG, payload)
                continue
            if opcode == _OP_PONG:
                continue
            if opcode == _OP_CLOSE:
                self._closed = True
                raise WSError("connection closed by server")
            if opcode != _OP_CONT:
                msg_opcode = opcode
            buffer += payload
            if len(buffer) > self._max_size:
                raise WSError("message exceeds max_size")
            if fin:
                if msg_opcode == _OP_TEXT:
                    return bytes(buffer).decode()
                buffer = bytearray()  # ignore binary; this agent only speaks JSON text
                msg_opcode = None

    async def close(self) -> None:
        if not self._closed:
            self._closed = True
            with contextlib.suppress(OSError, WSError):
                await self._send_frame(_OP_CLOSE, struct.pack("!H", 1000))
        with contextlib.suppress(OSError):
            self._writer.close()


def _dashboard_ssl_context() -> ssl.SSLContext:
    """TLS context for the agent's own connections (dashboard WebSocket; a downstream
    build also uses it for package downloads). The enroll request is separate.

    Verifies by default. ``insecure_tls`` in the config turns verification off for
    a lab server behind a CA the box does not trust; it is never implied and
    logs on every use so it cannot go unnoticed.
    """
    ctx = ssl.create_default_context()
    if getattr(_STATE.config, "insecure_tls", False):
        log.warning("insecure_tls is set: NOT verifying TLS certificates")
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def ws_connect(url: str, headers: dict[str, str], max_size: int) -> WebSocket:
    """Open a WebSocket connection (ws:// or wss://) and perform the handshake."""
    parts = urlsplit(url)
    secure = parts.scheme == "wss"
    host = parts.hostname or ""
    port = parts.port or (443 if secure else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    ssl_ctx = _dashboard_ssl_context() if secure else None
    reader, writer = await asyncio.open_connection(
        host, port, ssl=ssl_ctx, server_hostname=host if secure else None
    )

    key = base64.b64encode(os.urandom(16)).decode()
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    lines += [f"{k}: {v}" for k, v in headers.items()]
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode())
    await writer.drain()

    status_line = await reader.readline()
    if b" 101 " not in status_line and not status_line.startswith(b"HTTP/1.1 101"):
        writer.close()
        raise WSError(f"handshake failed: {status_line.decode(errors='replace').strip()}")
    resp_headers: dict[str, str] = {}
    while True:
        line = await reader.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        k, _, v = line.decode(errors="replace").partition(":")
        resp_headers[k.strip().lower()] = v.strip()
    if resp_headers.get("sec-websocket-accept", "") != _ws_accept_key(key):
        writer.close()
        raise WSError("handshake failed: bad Sec-WebSocket-Accept")
    return WebSocket(reader, writer, max_size)
# <<< shared:ws-client


# =============================================================================
# Self-update (Phase 1) — see docs/agent-architecture.md §5.
#
# The dashboard pushes new agent code over the authenticated WebSocket. We verify
# it (sha256 + syntax), back up the current file, atomically swap it in, set a
# probation marker, and exit 42 to ask the supervisor (run-agent.sh) to respawn
# into the new code. Two rollback layers protect against a bad update:
#   - probation watchdog (this process): no healthy reconnect within
#     _PROBATION_SECS → restore the backup and exit;
#   - supervisor (run-agent.sh): a fast crash with the marker present → restore
#     the backup before respawning.
# =============================================================================

_UPDATE_RESTART_CODE = 42
_PROBATION_SECS = 60
# _STATE.healthy is set once the dashboard accepts us (welcome received). Created
# inside the running loop in _main_async() so it never binds to the wrong event loop.


# >>> shared:self-update — generated from agent/src/shared/self-update.py; edit there, run `just build-agent`
# to orbit_agent.py AND orbit_agent_linux.py — test_agent_split enforces
# byte equality of this block.
def _self_path() -> str:
    return os.environ.get("AGENT_SELF_PATH") or os.path.abspath(__file__)


def _marker_path() -> str:
    return _self_path() + ".updating"


def _backup_path() -> str:
    return _self_path() + ".bak"


# --- Update signing (Ed25519, pure stdlib verify) ----------------------------
# Set → every self-update must carry a valid Ed25519 signature over the code, so a
# compromised dashboard cannot push forged code (the private key is offline, never
# on the dashboard). Sign each release with scripts/sign_agent.py (just sign-agent),
# which writes orbit_agent.py.sig; the dashboard relays it. Empty disables enforcement.
# IMPORTANT: never release a build with this set but no matching .sig served — the
# agent would reject every subsequent update.
_UPDATE_PUBKEY = "082a588e9b9e4aec7eb3799f18ff545878be235b3158a07562db335a006cdedd"

_ED_P = 2**255 - 19
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P)
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if x % 2 != 0:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_B = (_ed_recover_x(_ED_BY) % _ED_P, _ED_BY % _ED_P)


def _ed_add(pt1: tuple[int, int], pt2: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = pt1
    x2, y2 = pt2
    x3 = (x1 * y2 + x2 * y1) * pow(1 + _ED_D * x1 * x2 * y1 * y2, _ED_P - 2, _ED_P)
    y3 = (y1 * y2 + x1 * x2) * pow(1 - _ED_D * x1 * x2 * y1 * y2, _ED_P - 2, _ED_P)
    return (x3 % _ED_P, y3 % _ED_P)


def _ed_mul(pt: tuple[int, int], e: int) -> tuple[int, int]:
    if e == 0:
        return (0, 1)
    q = _ed_mul(pt, e // 2)
    q = _ed_add(q, q)
    if e & 1:
        q = _ed_add(q, pt)
    return q


def _ed_bit(h: bytes, i: int) -> int:
    return (h[i // 8] >> (i % 8)) & 1


def _ed_decodepoint(s: bytes) -> tuple[int, int]:
    y = sum(2**i * _ed_bit(s, i) for i in range(255))
    x = _ed_recover_x(y)
    if x & 1 != _ed_bit(s, 255):
        x = _ED_P - x
    if (-x * x + y * y - 1 - _ED_D * x * x * y * y) % _ED_P != 0:
        raise ValueError("point not on curve")
    return (x, y)


def _ed25519_verify(signature: bytes, message: bytes, public_key: bytes) -> bool:
    """RFC 8032 Ed25519 verify — pure Python (slow ref; run once per update)."""
    if len(signature) != 64 or len(public_key) != 32:
        return False
    try:
        r = _ed_decodepoint(signature[:32])
        a = _ed_decodepoint(public_key)
    except (ValueError, IndexError):
        return False
    s = sum(2**i * _ed_bit(signature[32:], i) for i in range(256))
    h = hashlib.sha512(signature[:32] + public_key + message).digest()
    hh = sum(2**i * _ed_bit(h, i) for i in range(512))
    return _ed_mul(_ED_B, s) == _ed_add(r, _ed_mul(a, hh))


def _signature_ok(code: bytes, signature_b64: str) -> bool:
    """True if signing is disabled, or the Ed25519 signature over ``code`` is valid."""
    if not _UPDATE_PUBKEY:
        return True  # signing not enforced (dev / no baked key)
    try:
        sig = base64.b64decode(signature_b64, validate=True)
        pub = bytes.fromhex(_UPDATE_PUBKEY)
    except (ValueError, TypeError):
        return False
    return _ed25519_verify(sig, code, pub)


def _skip_sig_check() -> bool:
    """DEV ONLY: True if signature enforcement is explicitly disabled.

    Honors the AGENT_INSECURE_SKIP_SIG=1 env var (locally-run agent) and the
    ``insecure_skip_sig`` config flag (installed agent). Logs loudly so an accidental
    prod use is obvious. Never returns True on its own — both channels are opt-in.
    """
    env_on = os.environ.get("AGENT_INSECURE_SKIP_SIG") == "1"
    # Read the active config (_STATE.config). The old globals().get("cfg") always
    # returned None (no module-level `cfg`), so the config flag was dead.
    cfg_on = bool(getattr(_STATE.config, "insecure_skip_sig", False))
    if env_on or cfg_on:
        log.warning(
            "INSECURE: self-update signature verification DISABLED "
            "(%s) — dev only, never use in production",
            "env AGENT_INSECURE_SKIP_SIG" if env_on else "config insecure_skip_sig",
        )
        return True
    return False


def _verify_update_code(code: bytes, expected_sha256: str) -> bool:
    """Integrity (sha256) + syntax (compile) check before any swap.

    Note: compile() only catches syntax errors, not runtime failures — the real
    health gate is the probation reconnect below.
    """
    if hashlib.sha256(code).hexdigest() != (expected_sha256 or "").lower():
        return False
    try:
        compile(code, "<agent-update>", "exec")
    except (SyntaxError, ValueError):
        return False
    return True


_CODE_VERSION_RE = re.compile(rb"""__version__\s*=\s*["']([0-9][0-9.]*)["']""")


def _version_tuple(version: str) -> tuple[int, ...]:
    """Numeric SemVer-ish tuple; leading digits of each dotted part (rest ignored)."""
    out: list[int] = []
    for part in version.split("."):
        m = re.match(r"\d+", part)
        out.append(int(m.group()) if m else 0)
    return tuple(out)


def _code_version(code: bytes) -> str | None:
    """The ``__version__`` embedded in pushed agent source — the version that will
    actually run after the swap. The signature covers ``code``, so reading the
    version from it binds the anti-rollback check to authenticated content; the
    unsigned ``version`` push param could otherwise be forged over old signed code."""
    m = _CODE_VERSION_RE.search(code)
    return m.group(1).decode() if m else None


def _is_forward_update(code: bytes) -> bool:
    """True only if the pushed code's embedded version is strictly newer than ours.

    Anti-rollback: every prior release is validly signed, so signature checks alone
    don't stop a compromised dashboard from replaying an old (vulnerable) build as an
    "update". Refuse anything not strictly forward, and refuse code with no version."""
    pushed = _code_version(code)
    if pushed is None:
        return False
    return _version_tuple(pushed) > _version_tuple(__version__)


def _apply_update(code: bytes, version: str) -> None:
    """Back up the running agent, atomically swap in new code, set the marker.

    The temp file is written in the target directory so os.replace stays atomic
    (same filesystem). Errors propagate so a half-write never goes live.
    """
    target = _self_path()
    tmp = target + ".new"
    with open(tmp, "wb") as f:
        f.write(code)
        f.flush()
        os.fsync(f.fileno())
    with contextlib.suppress(OSError):
        os.replace(target, _backup_path())
    os.replace(tmp, target)
    Path(_marker_path()).write_text(version)


def _rollback() -> bool:
    """Restore the backup over the agent file and clear the marker."""
    bak = _backup_path()
    if not os.path.exists(bak):
        return False
    try:
        os.replace(bak, _self_path())
    except OSError:
        return False
    with contextlib.suppress(OSError):
        os.remove(_marker_path())
    return True


def _clear_probation() -> None:
    """Probation passed: drop the marker and the backup."""
    with contextlib.suppress(OSError):
        os.remove(_marker_path())
    with contextlib.suppress(OSError):
        os.remove(_backup_path())


async def _handle_self_update(ws: WebSocket, request_id: str, params: dict) -> None:
    """Verify + stage a pushed update, ack, then exit for the supervisor to respawn.

    The unsigned ``version`` param is intentionally ignored — anti-rollback gates on
    the version embedded in the signature-covered code (see ``_is_forward_update``).
    """
    try:
        code = base64.b64decode(params.get("code", ""), validate=True)
    except (ValueError, TypeError):
        await _send_update_result(ws, request_id, False, "invalid base64 code")
        return
    if not _verify_update_code(code, params.get("sha256", "")):
        await _send_update_result(ws, request_id, False, "verification failed (sha256/syntax)")
        return
    if not _skip_sig_check() and not _signature_ok(code, params.get("signature", "")):
        await _send_update_result(ws, request_id, False, "signature verification failed")
        return
    # Anti-rollback: gate on the version embedded in the (signature-covered) code,
    # not the unsigned `version` param — refuse a replay of an older signed build.
    if not _is_forward_update(code):
        pushed = _code_version(code) or "unknown"
        await _send_update_result(
            ws,
            request_id,
            False,
            f"downgrade refused: pushed {pushed} not newer than {__version__}",
        )
        return
    staged = _code_version(code)  # validated forward above
    try:
        await asyncio.get_event_loop().run_in_executor(None, _apply_update, code, staged)
    except OSError as exc:
        await _send_update_result(ws, request_id, False, f"apply failed: {exc}")
        return
    await _send_update_result(ws, request_id, True, f"update staged to {staged}, restarting")
    log.info("self-update: staged %s, exiting for supervisor respawn", staged)
    await ws.close()
    os._exit(_UPDATE_RESTART_CODE)


async def _send_update_result(ws: WebSocket, request_id: str, success: bool, output: str) -> None:
    await ws.send(json.dumps({
        "type": "command_result",
        "request_id": request_id,
        "action": "agent.update",
        "result": {"success": success, "output": output},
    }))
# <<< shared:self-update


# =============================================================================
# Uninstall (dashboard-triggered) — remove the agent's own footprint.
#
# The agent can't cleanly remove itself while running: the supervisor respawns it
# on any exit. So we ack the command, then a DETACHED script does the teardown
# AFTER we're gone — stopping the unit first so nothing respawns, then killing
# stragglers, then removing files + unit + config.
#
# Two systemd traps make "detached" harder than on FreeBSD (both hit live on
# prox3, 2026-08-07: unit stopped but every file left behind):
#   1. A plain child of the agent stays in the orbit-agent.service cgroup
#      (start_new_session detaches the session, NOT the cgroup), so its own
#      `systemctl disable --now` kills the script mid-run — nothing after that
#      line ever executes. Escape via a systemd-run transient unit.
#   2. The unit runs with PrivateTmp=yes: a /tmp script is invisible to that
#      transient unit (different mount namespace). Write the script into
#      install_dir instead — root-owned 0755 dir, so no /tmp symlink risk; the
#      final rm -rf is safe because the running script keeps its inode.
# =============================================================================

def _build_uninstall_script(install_dir: str) -> str:
    """Build the detached teardown script (linux/systemd). Order matters: the
    supervisor dies first, else it respawns the agent mid-removal.

    A host may be re-added (fresh install, new config with a new enroll code)
    while this script still waits: it remembers the config's checksum and the
    agent's pids BEFORE the wait, and stops touching anything as soon as the
    config changed — only the old agent's own processes are ever killed."""
    cfg = shlex.quote(CONFIG_PATH)
    return (
        "#!/bin/sh\n"
        f'orig="$(cksum < {cfg} 2>/dev/null)"\n'
        f"ours() {{ [ \"$(cksum < {cfg} 2>/dev/null)\" = \"$orig\" ]; }}\n"
        '_pids="$(pgrep -f run-agent.sh 2>/dev/null) $(pgrep -f orbit_agent.py 2>/dev/null)"\n'
        "sleep 3\n"  # let the ack flush over the WS before we kill the agent
        "ours || exit 0\n"  # re-installed meanwhile: leave the new agent alone
        # Stop + disable the unit first (systemd would otherwise respawn the
        # supervisor), then SIGKILL the old agent's stragglers in a retry loop.
        "systemctl disable --now orbit-agent >/dev/null 2>&1\n"
        "i=0\n"
        "while [ $i -lt 6 ]; do\n"
        "  ours || exit 0\n"
        "  alive=\n"
        '  for p in $_pids; do kill -0 "$p" 2>/dev/null && alive="$alive $p"; done\n'
        '  [ -z "$alive" ] && break\n'
        '  for p in $alive; do kill -9 "$p" 2>/dev/null; done\n'
        "  sleep 1\n"
        "  i=$((i + 1))\n"
        "done\n"
        "ours || exit 0\n"
        "rm -f /etc/systemd/system/orbit-agent.service\n"
        "systemctl daemon-reload >/dev/null 2>&1\n"
        f"rm -rf {shlex.quote(install_dir)}\n"
        f"rm -f {cfg}\n"
    )


async def _handle_uninstall(ws: WebSocket, request_id: str, params: dict) -> None:
    """Ack, then a detached script removes the agent (supervisor first) + unit."""
    install_dir = os.path.dirname(_self_path())

    try:
        # See the section comment: script outside PrivateTmp, launched outside
        # the service cgroup, or `systemctl disable --now` reaps it mid-run.
        sh_path = os.path.join(install_dir, "orbit-uninstall.sh")
        _write_private(Path(sh_path), _build_uninstall_script(install_dir))
        if shutil.which("systemd-run"):
            argv = ["systemd-run", "--collect", "/bin/sh", sh_path]
        else:  # no systemd → no cgroup kill either; a detached child suffices
            argv = ["/bin/sh", sh_path]
        subprocess.Popen(
            argv,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,  # detach so it survives the agent's death
        )
        ok, output = True, "uninstall started; agent removing itself"
    except OSError as exc:
        ok, output = False, f"uninstall failed to start: {exc}"

    await ws.send(json.dumps({
        "type": "command_result",
        "request_id": request_id,
        "action": "agent.uninstall",
        "result": {"success": ok, "output": output},
    }))
    log.warning("agent.uninstall: %s", output)

    if ok:
        # Exit NOW so the detached script reparents to init and can reap the
        # respawned agent from outside the process tree (see the retry loop).
        with contextlib.suppress(Exception):
            await ws.close()
        os._exit(0)


# >>> shared:probation — generated from agent/src/shared/probation.py; edit there, run `just build-agent`
# to orbit_agent.py AND orbit_agent_linux.py — test_agent_split enforces
# byte equality of this block.
async def _probation_watchdog(healthy: asyncio.Event) -> None:
    """If we just self-updated, demand a healthy reconnect or roll back."""
    try:
        await asyncio.wait_for(healthy.wait(), _PROBATION_SECS)
    except asyncio.TimeoutError:
        log.error(
            "self-update: probation FAILED (no healthy connect in %ds), rolling back",
            _PROBATION_SECS,
        )
        _rollback()
        os._exit(1)
# <<< shared:probation


# =============================================================================
# WebSocket connection loop
# =============================================================================

async def agent_loop(cfg: Config) -> None:
    """Main loop: connect to dashboard, push data, listen for commands."""

    url = cfg.dashboard_url
    if not url:
        log.error("dashboard_url not configured, exiting")
        return

    reconnect_delay = 5

    while True:
        ws: WebSocket | None = None
        try:
            log.info("connecting to %s", url)
            ws = await ws_connect(
                url,
                headers={"Authorization": f"Bearer {cfg.agent_token}"},
                max_size=10 * 1024 * 1024,  # 10MB for config backups
            )
            log.info("connected to dashboard")
            reconnect_delay = 5  # reset on successful connect

            # Send initial handshake
            await ws.send(json.dumps({
                "type": "hello",
                "agent_id": cfg.agent_id,
                "agent_version": __version__,
                "hostname": platform.node(),
                "platform": detect_platform(),
                # Deployed Checkmk-script sha (linux, §25) — the backend pushes
                # a signed refresh via checkmk.update when it differs.
                "checkmk_sha256": _checkmk_script_sha(),
            }))

            # Run push, listen and keepalive concurrently
            tasks = [
                asyncio.create_task(_push_loop(ws, cfg)),
                asyncio.create_task(_listen_loop(ws)),
                asyncio.create_task(_keepalive_loop(ws)),
            ]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in pending:
                t.cancel()
            for t in done:
                if t.exception():
                    log.warning("task ended with error: %s", t.exception())

        except Exception as exc:  # noqa: BLE001 — any failure → reconnect with backoff
            log.warning("connection lost: %s, reconnecting in %ds", exc, reconnect_delay)
        finally:
            if ws is not None:
                await ws.close()

        # Jitter so a fleet dropped by one backend restart doesn't reconnect (and
        # hammer the WS handshake + first push) in the same second.
        await asyncio.sleep(reconnect_delay + random.uniform(0, 5))
        reconnect_delay = min(reconnect_delay * 2, 120)  # exponential backoff, max 2min


# >>> shared:push-loop — generated from agent/src/shared/push-loop.py; edit there, run `just build-agent`
# to orbit_agent.py AND orbit_agent_linux.py — test_agent_split enforces
# byte equality of this block.
async def _keepalive_loop(ws: WebSocket) -> None:
    """Ping periodically (NAT keepalive) and detect a dead peer.

    If nothing has arrived from the server for _RECV_TIMEOUT (no pong, no data),
    the connection is dead (backend restart / half-open TCP) — raise so the main
    loop tears down and reconnects instead of hanging on a silent socket.
    """
    while True:
        await asyncio.sleep(_PING_INTERVAL)
        if ws.stale_seconds() > _RECV_TIMEOUT:
            raise WSError(f"no data from server in {_RECV_TIMEOUT}s — dead connection")
        await ws.ping()


def _apply_push_interval(value: object) -> None:
    """Apply a dashboard-pinned push cadence to the live config.

    The push loop reads ``cfg.push_interval`` each cycle, so mutating the shared
    ``_STATE.config`` takes effect on the next push. Ignores junk and guards against
    a 0/negative value that would turn the push loop into a hot loop.
    """
    cfg = _STATE.config
    if value is None or cfg is None:
        return
    try:
        seconds = int(value)
    except (TypeError, ValueError):
        return
    if seconds < 1 or seconds == cfg.push_interval:
        return
    cfg.push_interval = seconds
    log.info("push interval set to %ds (dashboard)", seconds)


async def _push_loop(ws: WebSocket, cfg: Config) -> None:
    """Push metrics snapshot every N seconds.

    The initial random sleep spreads the fleet's push phase across the interval:
    a backend restart drops every agent at once and they all reconnect within the
    same backoff window — without the jitter the whole fleet then pushes in the
    same second, every cycle, in lockstep (INSERT spikes on the dashboard DB).
    Capped at 30s so a large operator-set interval can't delay first data past
    the dashboard's stale threshold (120s).
    """
    await asyncio.sleep(random.uniform(0, min(cfg.push_interval, 30)))
    while True:
        try:
            snapshot = await asyncio.get_event_loop().run_in_executor(None, collect_all)
        except Exception as exc:
            # A single collector raising must NOT kill the push loop — that would
            # take the agent silent (dashboard: "agent silent for >120s") over one
            # bad field. Skip this cycle, keep the loop (and liveness) alive.
            log.warning("metrics collection failed, skipping cycle: %s", exc)
        else:
            try:
                await ws.send(json.dumps({"type": "metrics", "data": snapshot}))
                log.debug("pushed metrics snapshot")
            except Exception as exc:
                # Send failure means the socket is gone — let it propagate so the
                # outer connection loop reconnects.
                log.warning("push error: %s", exc)
                raise
        await asyncio.sleep(cfg.push_interval)
# <<< shared:push-loop


# =============================================================================
# GUI proxy — raw TCP tunnel over the agent WS (see docs/agent-architecture.md §18)
#
# The dashboard can't path-proxy the firewall's web GUI (absolute URLs escape any
# path prefix). Instead the dashboard exposes a local endpoint that tunnels raw TCP
# to the box's GUI port through this agent: the browser speaks TLS end-to-end with
# the firewall (self-signed cert), so AJAX/forms/live views just work — no HTML
# rewriting. Streams are multiplexed by id over the one agent WS; bytes are base64
# in JSON `tunnel` frames (the stdlib WS client is text-only).
# =============================================================================

# Interactive shell (SPIKE — see docs/agent-architecture.md §22). A dashboard
# `tunnel` frame with kind="shell" spawns a root PTY instead of a TCP connection
# to the GUI port. Root RCE by design. The gate is the DASHBOARD
# (DASH_SHELL_ENABLED + per-instance opt-in + write/MFA auth), same trust model as
# the GUI tunnel — so no per-box marker is needed and it works fleet-wide. A box
# operator can still hard-disable this one box with ORBIT_AGENT_SHELL=0. (Trade-off,
# deliberate per operator request: unlike signed self-update there is no box-local
# opt-in, so a compromised dashboard could spawn a shell on any connected box.)


def _shell_allowed() -> bool:
    """Whether this box permits an interactive shell. Enabled by default; a box
    operator can locally hard-disable it with ORBIT_AGENT_SHELL=0. Checked per open."""
    return os.environ.get("ORBIT_AGENT_SHELL", "1") != "0"


def _agent_ws_exclude_bpf() -> str:
    """Return a BPF filter fragment that excludes the agent's own dashboard
    WebSocket traffic (so we don't capture the capture data itself, metrics, etc.)."""
    try:
        if _STATE.config and _STATE.config.dashboard_url:
            p = urlsplit(_STATE.config.dashboard_url)
            port = p.port or (443 if p.scheme == "wss" else 80)
            return f"not port {port}"
    except Exception:
        pass
    return ""


# Fallback PATH for the login shell (a proper login sources the box profile, which
# normally sets its own; this just guarantees the essentials pre-profile).
_SHELL_PATH = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"


class _TunnelManager:
    """Per-connection multiplexed streams: interactive root PTY shells and live
    captures. The firewall line additionally proxies raw TCP to the local GUI
    port — a linux server has no GUI, so plain tunnel opens are refused."""

    def __init__(self, ws: WebSocket):
        self._ws = ws
        self._writers: dict[str, asyncio.StreamWriter] = {}
        self._tasks: dict[str, asyncio.Task] = {}
        # Interactive shell streams: stream_id -> {"pid": int, "fd": master_fd}.
        self._shells: dict[str, dict] = {}
        # Live capture streams: stream_id -> subprocess.Process (tcpdump stdout pump)
        self._captures: dict[str, "asyncio.subprocess.Process"] = {}

    async def handle(self, msg: dict) -> None:
        op = msg.get("op")
        stream = str(msg.get("stream", ""))
        if not stream:
            return
        if op == "open":
            if msg.get("kind") == "shell":
                await self._open_shell(
                    stream, int(msg.get("rows") or 0), int(msg.get("cols") or 0)
                )
                return
            if msg.get("kind") == "capture":
                await self._open_capture(
                    stream,
                    str(msg.get("interface") or ""),
                    str(msg.get("filter") or ""),
                )
                return
            # GUI proxy is a firewall feature — no GUI on a linux server. Refuse
            # instead of connecting anywhere (the agent must never become a TCP
            # pivot; the firewall line pins its one allowed target instead).
            log.warning("tunnel %s: gui tunnel refused (linux line, §28)", stream)
            await self._send(stream, "close")
        elif op == "data":
            if stream in self._shells:
                self._shell_write(stream, msg.get("data", ""))
            else:
                await self._data(stream, msg.get("data", ""))
        elif op == "resize":
            self._shell_resize(stream, int(msg.get("rows") or 0), int(msg.get("cols") or 0))
        elif op == "close":
            if stream in self._shells:
                self._reap_shell(stream)
            elif stream in self._captures:
                self._close_capture(stream)
            else:
                self._close(stream)

    async def _data(self, stream: str, data_b64: str) -> None:
        writer = self._writers.get(stream)
        if writer is None:
            return
        try:
            writer.write(base64.b64decode(data_b64))
            await writer.drain()
        except (OSError, ValueError):
            self._close(stream)

    def _close(self, stream: str, cancel_task: bool = True) -> None:
        writer = self._writers.pop(stream, None)
        if writer is not None:
            with contextlib.suppress(OSError):
                writer.close()
        task = self._tasks.pop(stream, None)
        if cancel_task and task is not None and task is not asyncio.current_task():
            task.cancel()

    async def _send(self, stream: str, op: str, data: str | None = None) -> None:
        frame: dict = {"type": "tunnel", "op": op, "stream": stream}
        if data is not None:
            frame["data"] = data
        with contextlib.suppress(WSError, OSError):
            await self._ws.send(json.dumps(frame))

    # --- interactive shell (PTY) ---------------------------------------------

# >>> shared:shell-capture — generated from agent/src/shared/shell-capture.py; edit there, run `just build-agent`
# to orbit_agent.py AND orbit_agent_linux.py — test_agent_split enforces
# byte equality of this block.
    async def _open_shell(self, stream: str, rows: int, cols: int) -> None:
        """Fork root's login shell on a fresh PTY and pump its output to the dashboard.

        We exec exactly what sshd would: root's own login shell (from the passwd
        db) as a *login* shell, chdir'd to its home. On pfSense that is /bin/sh,
        whose /root/.profile launches the console menu (/etc/rc.initial); on
        OPNsense the shell IS the menu (/usr/local/sbin/opnsense-shell). So the box
        presents its familiar console screen instead of a bare prompt.

        pty.fork() gives the child a controlling terminal (login_tty), so the menu,
        job control and password prompts behave like a real ssh session. The parent
        keeps the master fd non-blocking and feeds it to the event loop.
        """
        if not _shell_allowed():
            log.warning("shell %s: refused (not enabled on this box)", stream)
            await self._send(stream, "close")
            return
        try:
            pid, master_fd = pty.fork()
        except OSError as exc:
            log.warning("shell %s: fork failed: %s", stream, exc)
            await self._send(stream, "close")
            return
        if pid == 0:
            # Child: become root's login shell. Never returns; _exit on any failure
            # so a broken exec can't fall back into agent code inside the fork.
            try:
                pw = pwd.getpwuid(0)
                shell = pw.pw_shell or "/bin/sh"
                home = pw.pw_dir or "/root"
                env = os.environ.copy()
                env["TERM"] = "xterm-256color"
                env["HOME"] = home
                env["USER"] = pw.pw_name or "root"
                env["LOGNAME"] = pw.pw_name or "root"
                env["SHELL"] = shell
                env.setdefault("PATH", _SHELL_PATH)
                # Mark this as an interactive remote-tty login (which it is): the
                # pfSense /root/.profile only launches the console menu when SSH_TTY
                # is set OR TERM is in a short whitelist that excludes
                # xterm-256color. sshd sets SSH_TTY to the slave tty — do the same.
                with contextlib.suppress(OSError):
                    env["SSH_TTY"] = os.ttyname(0)
                with contextlib.suppress(OSError):
                    os.chdir(home)
                # argv0 with a leading "-" marks a LOGIN shell, so it sources the
                # box profile — that is what raises the native console menu, exactly
                # as sshd does. Fall back to /bin/sh if the passwd shell is broken.
                argv0 = "-" + os.path.basename(shell)
                try:
                    os.execve(shell, [argv0], env)
                except OSError:
                    os.execve("/bin/sh", ["-sh"], env)
            except Exception:  # noqa: BLE001 — child must die, not raise
                os._exit(127)
        # Parent.
        os.set_blocking(master_fd, False)
        self._shells[stream] = {"pid": pid, "fd": master_fd, "task": None}
        if rows and cols:
            self._set_winsize(master_fd, rows, cols)
        log.info("shell %s: pty opened (pid %d)", stream, pid)
        self._shells[stream]["task"] = asyncio.create_task(self._pty_pump(stream, master_fd))

    async def _pty_pump(self, stream: str, fd: int) -> None:
        """Drain the PTY master and forward output, awaiting each send so a flood of
        box output (e.g. a root `yes`) applies backpressure instead of piling up
        unbounded in-flight send tasks. Waits for readability between reads."""
        loop = asyncio.get_event_loop()
        try:
            while True:
                try:
                    data = os.read(fd, 65536)
                except (BlockingIOError, InterruptedError):
                    fut = loop.create_future()
                    loop.add_reader(fd, lambda f=fut: f.done() or f.set_result(None))
                    try:
                        await fut
                    finally:
                        with contextlib.suppress(Exception):
                            loop.remove_reader(fd)
                    continue
                except OSError:
                    break
                if not data:  # EOF — the shell exited
                    break
                await self._send(stream, "data", base64.b64encode(data).decode())
        finally:
            self._reap_shell(stream)

    def _shell_write(self, stream: str, data_b64: str) -> None:
        sh = self._shells.get(stream)
        if sh is None:
            return
        try:
            os.write(sh["fd"], base64.b64decode(data_b64))
        except (OSError, ValueError):
            self._reap_shell(stream)

    def _shell_resize(self, stream: str, rows: int, cols: int) -> None:
        sh = self._shells.get(stream)
        if sh is None or not rows or not cols:
            return
        self._set_winsize(sh["fd"], rows, cols)

    @staticmethod
    def _set_winsize(fd: int, rows: int, cols: int) -> None:
        with contextlib.suppress(OSError):
            fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def _reap_shell(self, stream: str, notify: bool = True) -> None:
        sh = self._shells.pop(stream, None)
        if sh is None:
            return
        task = sh.get("task")
        if task is not None and task is not asyncio.current_task():
            task.cancel()
        with contextlib.suppress(Exception):
            asyncio.get_event_loop().remove_reader(sh["fd"])
        with contextlib.suppress(OSError):
            os.close(sh["fd"])
        with contextlib.suppress(OSError):
            os.kill(sh["pid"], signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(sh["pid"], 0)
        log.info("shell %s: closed (pid %d)", stream, sh["pid"])
        if notify:
            asyncio.create_task(self._send(stream, "close"))

    def shutdown(self) -> None:
        for task in list(self._tasks.values()):
            task.cancel()
        for writer in list(self._writers.values()):
            with contextlib.suppress(OSError):
                writer.close()
        for stream in list(self._shells):
            self._reap_shell(stream, notify=False)
        for stream in list(self._captures):
            self._close_capture(stream, notify=False)
        self._tasks.clear()
        self._writers.clear()
        self._captures.clear()

    # --- live packet capture stream (pcap over tunnel) -----------------------

    async def _open_capture(self, stream: str, interface: str, filt: str) -> None:
        """Start tcpdump and stream raw pcap bytes back as tunnel data frames.

        This enables live capture/view in the browser tab.
        """
        if stream in self._captures:
            await self._send(stream, "close")
            return
        iface = _safe_iface_arg(interface.strip() or "em0")
        if not iface:
            log.warning("capture %s: refused interface %r", stream, interface)
            await self._send(stream, "error", "invalid interface name")
            await self._send(stream, "close")
            return
        # Robust lookup: agent's daemon env may have minimal PATH (no /usr/sbin)
        # while interactive root shell does. Common locations on OPNsense/pfSense.
        search_path = os.environ.get("PATH", "") + ":/usr/sbin:/sbin:/usr/local/sbin"
        tcpdump_bin = shutil.which("tcpdump", path=search_path) or "/usr/sbin/tcpdump"
        cmd: list[str] = [tcpdump_bin, "-i", iface, "-U", "-w", "-"]
        user_filt = (filt or "").strip()
        agent_excl = _agent_ws_exclude_bpf()
        if user_filt and agent_excl:
            final_filt = f"({user_filt}) and {agent_excl}"
        elif user_filt:
            final_filt = user_filt
        elif agent_excl:
            final_filt = agent_excl
        else:
            final_filt = ""
        cmd += _tcpdump_filter_args(final_filt)
        log.info("capture %s: exec %s", stream, " ".join(cmd))
        try:
            env = os.environ.copy()
            env["PATH"] = search_path  # ensure child sees tcpdump etc.
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            self._captures[stream] = proc
            self._tasks[stream] = asyncio.create_task(self._pump_capture(stream, proc))
            log.info("capture %s: started tcpdump on %s filter=%r", stream, iface, filt)
            await self._send(stream, "started")  # confirm to dashboard that pump is running
            # drain stderr for diagnostics (e.g. "no such interface", permission)
            asyncio.create_task(self._drain_stderr(stream, proc))
        except Exception as exc:  # noqa: BLE001
            log.warning("capture %s: failed to start: %s", stream, exc)
            await self._send(stream, "error", str(exc)[:200])
            await self._send(stream, "close")
            self._captures.pop(stream, None)

    async def _drain_stderr(self, stream: str, proc: "asyncio.subprocess.Process") -> None:
        """Log any stderr from tcpdump (errors like bad interface appear here)."""
        try:
            assert proc.stderr is not None
            while True:
                line = await proc.stderr.readline()
                if not line:
                    break
                msg = line.decode(errors="replace").strip()
                if msg:
                    if "listening on" in msg.lower():
                        # Normal startup banner from tcpdump (goes to stderr), not an error.
                        log.info("capture %s: tcpdump: %s", stream, msg)
                    else:
                        log.warning("capture %s: tcpdump stderr: %s", stream, msg)
                        # surface real errors (e.g. "no such interface", permission) to UI
                        await self._send(stream, "error", msg[:200])
        except Exception:
            pass

    async def _pump_capture(self, stream: str, proc: "asyncio.subprocess.Process") -> None:
        """Read tcpdump stdout (pcap stream) and forward as base64 data frames."""
        try:
            assert proc.stdout is not None
            while True:
                chunk = await proc.stdout.read(8192)
                if not chunk:
                    break
                await self._send(stream, "data", base64.b64encode(chunk).decode())
        except Exception:  # noqa: BLE001
            pass
        finally:
            await self._send(stream, "close")
            self._close_capture(stream, cancel_task=False)

    def _close_capture(self, stream: str, notify: bool = True, cancel_task: bool = True) -> None:
        proc = self._captures.pop(stream, None)
        if proc is not None:
            with contextlib.suppress(ProcessLookupError):
                proc.terminate()
            # ensure it dies even if tcpdump ignores SIGTERM
            asyncio.create_task(self._force_kill(proc, delay=2))
        task = self._tasks.pop(stream, None)
        if cancel_task and task is not None and task is not asyncio.current_task():
            task.cancel()
        if notify:
            asyncio.create_task(self._send(stream, "close"))

    @staticmethod
    async def _force_kill(proc: "asyncio.subprocess.Process", delay: float = 2) -> None:
        await asyncio.sleep(delay)
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await _TunnelManager._wait_proc(proc)  # wait after kill too

    @staticmethod
    async def _wait_proc(proc: "asyncio.subprocess.Process") -> None:
        with contextlib.suppress(Exception):
            await proc.wait()
# <<< shared:shell-capture


async def _listen_loop(ws: WebSocket) -> None:
    """Listen for commands from the dashboard."""
    tunnels = _TunnelManager(ws)
    try:
        await _listen_loop_inner(ws, tunnels)
    finally:
        tunnels.shutdown()


async def _listen_loop_inner(ws: WebSocket, tunnels: _TunnelManager) -> None:
    while True:
        raw = await ws.recv()
        try:
            msg = json.loads(raw)
            msg_type = msg.get("type", "")

            if msg_type == "tunnel":
                await tunnels.handle(msg)
                continue

            if msg_type == "welcome":
                # Dashboard may pin our push cadence (per-instance override or the
                # global default); the push loop reads cfg each cycle, so it sticks.
                _apply_push_interval(msg.get("push_interval"))
                # Dashboard accepted us. If we just self-updated, probation passes.
                if os.path.exists(_marker_path()):
                    _clear_probation()
                    log.info("self-update: probation passed (healthy connect)")
                if _STATE.healthy is not None:
                    _STATE.healthy.set()

            elif msg_type == "command":
                action = msg.get("action", "")
                params = msg.get("params", {})
                request_id = msg.get("request_id", "")

                if action == "agent.update":
                    # Stages new code, acks, then exits — does not return here.
                    await _handle_self_update(ws, request_id, params)
                    continue

                if action == "agent.uninstall":
                    # Acks, then a detached script removes the agent — no return.
                    await _handle_uninstall(ws, request_id, params)
                    continue

                if action == "status.refresh":
                    # On-demand re-check: collect and push a fresh snapshot BEFORE
                    # acking — the dashboard ingests frames in order, so its cache
                    # is already fresh when the command result resolves.
                    try:
                        snapshot = await asyncio.get_event_loop().run_in_executor(
                            None, collect_all
                        )
                        await ws.send(json.dumps({"type": "metrics", "data": snapshot}))
                        result = {"success": True, "output": "snapshot pushed"}
                    except Exception as exc:  # noqa: BLE001 — report, keep the loop alive
                        result = {"success": False, "output": str(exc)[:500]}
                    await ws.send(json.dumps({
                        "type": "command_result",
                        "request_id": request_id,
                        "action": action,
                        "result": result,
                    }))
                    continue

                if action == "refresh.full":
                    # Like status.refresh, but first zero the interval gates so the
                    # normally-throttled collectors run now: logfiles (hourly),
                    # firmware (~12h), the Checkmk run (60 s) and the config-backup
                    # dedupe. Then push one
                    # fresh snapshot before acking. The firmware verdict must be
                    # dropped, not just its timestamp: with uptime < the check
                    # interval, monotonic()-0 stays below the window and the
                    # stale verdict would be served as fresh.
                    _last_log_ts[0] = -1.0  # collect-NOW marker (0.0 would re-jitter)
                    _STATE.fw_verdict = {}
                    _STATE.fw_check_ts = 0.0
                    _STATE.extip_ts = 0.0
                    _STATE.checkmk_ts = 0.0
                    try:
                        snapshot = await asyncio.get_event_loop().run_in_executor(
                            None, collect_all
                        )
                        await ws.send(json.dumps({"type": "metrics", "data": snapshot}))
                        result = {"success": True, "output": "full snapshot pushed"}
                    except Exception as exc:  # noqa: BLE001 — report, keep the loop alive
                        result = {"success": False, "output": str(exc)[:500]}
                    await ws.send(json.dumps({
                        "type": "command_result",
                        "request_id": request_id,
                        "action": action,
                        "result": result,
                    }))
                    continue

                if action == "reconnect":
                    # Ack first, then leave the listen loop so the outer supervisor
                    # tears this connection down and reconnects (5s backoff + jitter).
                    await ws.send(json.dumps({
                        "type": "command_result",
                        "request_id": request_id,
                        "action": action,
                        "result": {"success": True, "output": "reconnecting"},
                    }))
                    return

                # Execute in thread pool to not block the event loop
                result = await asyncio.get_event_loop().run_in_executor(
                    None, execute_command, action, params
                )
                await ws.send(json.dumps({
                    "type": "command_result",
                    "request_id": request_id,
                    "action": action,
                    "result": result,
                }))

            elif msg_type == "config_update":
                # Dashboard pushes config: connectivity monitors + push
                # cadence. Each key is applied only when present, so a partial
                # frame never wipes the others (ipsec_ping_monitors frames from
                # the shared backend path are simply ignored on the linux line).
                data = msg.get("data", {})
                conn_monitors = data.get("connectivity_monitors")
                if conn_monitors is not None:
                    _STATE.conn_monitors = (
                        conn_monitors if isinstance(conn_monitors, list) else []
                    )
                    log.info("applied %d connectivity monitor(s)", len(_STATE.conn_monitors))
                _apply_push_interval(data.get("push_interval"))

            elif msg_type == "ping":
                await ws.send(json.dumps({"type": "pong"}))

        except json.JSONDecodeError:
            log.warning("received non-JSON message, ignoring")
        except Exception as exc:
            log.warning("error handling message: %s", exc)


# =============================================================================
# Enrollment — exchange a one-time code for an agent token (see §16 chunk C2)
# =============================================================================

# >>> shared:enrollment — generated from agent/src/shared/enrollment.py; edit there, run `just build-agent`
# to orbit_agent.py AND orbit_agent_linux.py — test_agent_split enforces
# byte equality of this block.
def _derive_enroll_url(dashboard_url: str) -> str:
    """Turn the WS dashboard_url into the HTTP(S) enroll endpoint, or '' if unknown."""
    parts = urlsplit(dashboard_url)
    if not parts.netloc:
        return ""
    scheme = {"wss": "https", "ws": "http"}.get(parts.scheme, parts.scheme or "https")
    path = parts.path
    if path.endswith("/ws/agent"):
        path = path[: -len("/ws/agent")] + "/agent/enroll"
    else:
        path = "/api/agent/enroll"
    return f"{scheme}://{parts.netloc}{path}"


def _persist_token(cfg: Config, token: str) -> None:
    """Write the obtained token into the config file and drop the spent code.

    Critical: the enrollment code is single-use, so the token MUST survive a
    restart — otherwise the next boot re-enrolls with a consumed code and the
    agent can never reconnect.
    """
    try:
        p = Path(cfg.path)
        data = json.loads(p.read_text()) if p.exists() else {}
        data["agent_token"] = token
        data.pop("enroll_code", None)
        # Config holds agent_token + local_api_secret — write 0600 (no world-readable
        # window). write_text would create with root's umask (0644).
        _write_private(p, json.dumps(data, indent=4))
    except (OSError, ValueError) as exc:
        log.warning("enroll: could not persist token to %s: %s", cfg.path, exc)


def _enroll(cfg: Config) -> bool:
    """Exchange enroll_code for an agent_token before connecting, then persist it.

    Skips when an agent_token already exists (prefer it — a stored token must never
    be replaced by a re-enroll) or no code is configured. Returns True on success.
    """
    if cfg.agent_token or not cfg.enroll_code:
        return False
    url = cfg.enroll_url or _derive_enroll_url(cfg.dashboard_url)
    if not url:
        log.error("enroll: cannot derive enroll URL from dashboard_url")
        return False
    body = json.dumps({"code": cfg.enroll_code}).encode()
    try:
        # Remote dashboard: MUST verify TLS — this exchanges the one-time enroll
        # code (bootstrap secret) for the long-lived agent token. Only an explicit
        # lab-only `insecure_tls` in the config turns that off.
        insecure = bool(getattr(cfg, "insecure_tls", False))
        if insecure:
            log.warning("enroll: insecure_tls is set, NOT verifying the dashboard's TLS certificate")
        status, _, data = _http_request(
            url,
            "POST",
            {"Content-Type": "application/json"},
            body,
            timeout=15,
            verify=not insecure,
        )
    except (OSError, http.client.HTTPException) as exc:
        log.error("enroll: request to %s failed: %s", url, exc)
        return False
    if status != 200:
        log.error("enroll: server rejected code (HTTP %s)", status)
        return False
    try:
        token = json.loads(data).get("agent_token", "")
    except ValueError:
        token = ""
    if not token:
        log.error("enroll: no token in response")
        return False
    cfg.agent_token = token
    _persist_token(cfg, token)
    log.info("enroll: obtained and persisted agent token")
    return True
# <<< shared:enrollment


# =============================================================================
# Entrypoint
# =============================================================================

async def _main_async(cfg: Config) -> None:
    """Run the connection loop, plus a probation watchdog if we just self-updated."""
    _STATE.healthy = asyncio.Event()
    tasks = [asyncio.create_task(agent_loop(cfg))]
    if os.path.exists(_marker_path()):
        log.info("self-update: on probation — must connect healthy within %ds", _PROBATION_SECS)
        tasks.append(asyncio.create_task(_probation_watchdog(_STATE.healthy)))
    await asyncio.gather(*tasks)


def main() -> None:
    cfg = Config()
    _STATE.config = cfg
    logging.basicConfig(
        level=getattr(logging, cfg.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    log.info("orbit agent v%s starting (id=%s)", __version__, cfg.agent_id)
    log.info("dashboard: %s", cfg.dashboard_url)
    log.info("push interval: %ds", cfg.push_interval)

    if detect_platform() != "linux":
        # Linux line only (§28). A firewall that somehow received this file
        # (wrong update push) must die fast: the supervisor's probation
        # (marker + <60s runtime + .bak) then rolls back to the previous
        # agent instead of half-running server code on a firewall.
        log.error("linux agent line — OPNsense/pfSense run orbit_agent.py")
        raise SystemExit(1)

    # Enrollment: if bootstrapped with a one-time code instead of a token, trade it
    # for an agent_token and persist it before we try to connect (§16 chunk C2).
    if not cfg.agent_token and cfg.enroll_code:
        _enroll(cfg)

    # Graceful shutdown
    loop = asyncio.new_event_loop()

    def shutdown_handler(*_):
        log.info("shutting down")
        for task in asyncio.all_tasks(loop):
            task.cancel()

    signal.signal(signal.SIGTERM, shutdown_handler)
    signal.signal(signal.SIGINT, shutdown_handler)

    try:
        loop.run_until_complete(_main_async(cfg))
    except asyncio.CancelledError:
        pass
    finally:
        loop.close()
    log.info("agent stopped")


if __name__ == "__main__":
    main()
