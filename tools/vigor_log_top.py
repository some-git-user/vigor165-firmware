#!/usr/bin/env python3
"""vigor_log_top.py — interactive, top-like viewer for the Vigor syslog.

Streams the Vigor165 syslog from the log-collecting host over SSH and renders
it in a curses TUI with live filtering, like `top` for logs.

Nothing is installed on the server: it only runs `tail -F`. Parsing,
categorising and filtering all happen locally, using only the stdlib.

HOW THE LOGS ARRIVE
    DrayTek provides a proprietary Windows "Syslog Server" utility for
    reading Vigor logs. This deployment does not use it. The log host
    ingests the same data using standard Linux components, which are
    scriptable, headless and independent of the vendor toolchain:

      1. The Vigor is configured (Web UI: Syslog Save to -> Syslog Server)
         to forward its log over UDP to <log-host>:5140.
      2. rsyslogd loads the imudp input module and listens on that port.
         A drop-in rule (/etc/rsyslog.d/10-vigor.conf) routes by source IP
         into /var/log/vigor/vigor.log (events: firewall, DNS, DSL/PPPoE,
         system) and vigor-sessions.log (per-connection records). Each
         branch terminates with "stop", so entries are not duplicated into
         /var/log/syslog.
      3. logrotate (/etc/logrotate.d/vigor) retains approximately 30 days
         of events and 2 days of session records, compressed.

    The output is plain syslog text, so this viewer requires only `tail -F`
    over SSH; no agent, parser, or vendor software runs on the host. The
    DrayTek utility and this viewer are independent consumers of the same
    router log, with no dependency between them.

CONFIG
    The log host is never hardcoded. Give it in one of these ways, highest
    precedence first:

        --host <ssh-target>          # e.g. --host logserv
        $VIGOR_LOG_HOST              # e.g. export VIGOR_LOG_HOST=logserv
        ~/.config/vigor-log-top.conf # "host = logserv"

    The easiest setup is an ssh config alias, so no credentials ever appear in
    shell history:

        Host vigor-logs
            HostName <log-server-ip>
            User <user>

    then:  VIGOR_LOG_HOST=vigor-logs tools/vigor_log_top.py

    Host keys are accepted on first use (StrictHostKeyChecking=accept-new),
    which is fine on a trusted LAN but means a first connection over an
    untrusted network is not verified.

SETUP
    Nothing to prepare. ssh runs in BatchMode (it must: the TUI owns the
    terminal and ssh's stdin is /dev/null), so it can never ask for a
    passphrase itself. Instead, before the TUI starts, this script queries the
    agent and, if it holds no identities, runs `ssh-add` for the keys ssh
    would offer for that host. The passphrase is then obtained in one of three
    ways:

      1. Typed in the terminal. This is the default whenever a controlling
         terminal is available, and is safe because curses has not started yet.
      2. Entered in a GUI dialog (ssh-askpass or similar). Used only when no
         terminal can be typed into -- launched from a .desktop file or a
         wrapper -- and only if a display server and a helper are present.
      3. Otherwise the script exits with an error rather than hanging.

    Override with VIGOR_LOG_ASKPASS=0 (never a dialog), =1 (always use a
    dialog) or =/path/to/helper. In every case the passphrase is never an
    argument to a command and never appears in shell history. Use
    --no-agent-load to exit with an error instead of prompting.

EXAMPLES
    tools/vigor_log_top.py --host vigor-logs          # follow vigor.log
    tools/vigor_log_top.py --host vigor-logs -s       # + vigor-sessions.log
    tools/vigor_log_top.py --since 2h       # seed ~2h of history, then follow
    tools/vigor_log_top.py -f 'github|dns'  # start with a regex filter
    tools/vigor_log_top.py --input x.log    # offline: browse a captured file

KEYS
    /            enter regex filter (case-insensitive)
    c            hide one category (cycle)      C  show only one category
    f            pause / resume live follow
    UP/DOWN      scroll one line                PgUp/PgDn  scroll one page
    HOME         jump to top of buffer (pauses) END  back to the live tail
    t            toggle router clock vs local arrival time
    r            re-scan the buffer             q  quit
"""

from __future__ import annotations

import argparse
import atexit
import curses
import getpass
import os
import queue
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass

# --------------------------------------------------------------------------- #
# remote defaults
# --------------------------------------------------------------------------- #

# Nothing identifying about the log host is baked in: it comes from a flag,
# the environment, or a user-owned config file.
CONFIG_PATH = os.environ.get(
    "VIGOR_LOG_CONFIG",
    os.path.join(os.environ.get("XDG_CONFIG_HOME",
                                os.path.expanduser("~/.config")),
                 "vigor-log-top.conf"))
REMOTE_DIR = os.environ.get("VIGOR_LOG_DIR", "/var/log/vigor")
FALLBACK_DIR_NOTE = ("set the directory with --remote-dir or $VIGOR_LOG_DIR")


def read_config_file(path: str = CONFIG_PATH) -> dict[str, str]:
    """Read simple `key = value` lines. Missing file is not an error."""
    cfg: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                cfg[k.strip().lower()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    except OSError as e:
        print(f"warning: cannot read {path}: {e}", file=sys.stderr)
    return cfg


def resolve_host(cli_host: str | None, cfg: dict[str, str]) -> str | None:
    return cli_host or os.environ.get("VIGOR_LOG_HOST") or cfg.get("host")
EVENTS_LOG = "vigor.log"
SESSIONS_LOG = "vigor-sessions.log"

BUFFER_LINES = 20000          # ring buffer per source
SEED_LINES = 500              # lines read back when following starts
MAX_SEED = BUFFER_LINES       # --since cannot request more than the buffer holds
OBSERVED_RATE = 0.35          # avg lines/second in vigor.log

SSH_OPTS = [
    # -n: stdin from /dev/null. Without it, ssh inherits the terminal and
    # consumes every keystroke, leaving the TUI without keyboard input.
    "-n",
    # BatchMode: ssh must never prompt. It has no terminal to prompt on (see
    # -n above), so a prompt would just hang or be answered by nothing. Any
    # passphrase has to be in the agent beforehand -- see
    # ensure_agent_identities(), which arranges that before curses starts.
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=10",
    "-o", "ServerAliveInterval=30",
    "-o", "StrictHostKeyChecking=accept-new",
]

# --------------------------------------------------------------------------- #
# ssh agent bootstrap
# --------------------------------------------------------------------------- #

ASKPASS_CANDIDATES = ["ssh-askpass", "ssh-askpass-gnome", "ssh-askpass-kde",
                      "ksshaskpass", "lxqt-ssh-askpass", "ssh-askpass-mate"]
DEFAULT_KEY_NAMES = ["id_ed25519", "id_ecdsa_sk", "id_ecdsa", "id_rsa",
                     "id_dsa"]
LOAD_TIMEOUT = 120      # per key: one dialog or one typed answer, no retries


def terminal_usable() -> bool:
    """Whether a passphrase can be typed here, i.e. /dev/tty is reachable.

    sys.stdin.isatty() is not sufficient: a process may hold a pty on stdin
    without owning a controlling terminal (started with setsid, or by a wrapper
    that allocates a pty only to capture output). ssh-add reads the passphrase
    from /dev/tty regardless of its stdin, so in that state it would block on a
    prompt nobody can answer.
    """
    try:
        fd = os.open("/dev/tty", os.O_RDWR)
    except OSError:
        return False
    os.close(fd)
    return True


def find_askpass() -> str | None:
    """GUI passphrase helper to use, or None to prompt on the terminal.

    The terminal prompt is the default whenever a controlling terminal is
    available, and it takes precedence over an inherited SSH_ASKPASS: editors
    such as VS Code export SSH_ASKPASS and SSH_ASKPASS_REQUIRE=force into every
    terminal, which would otherwise redirect the prompt to a GUI dialog the
    user did not request. A helper is used only when no terminal can be typed
    into (started from a launcher, a .desktop file or a wrapper) or when the
    user opts in with VIGOR_LOG_ASKPASS. It is skipped when no display server
    is present, because an askpass helper without one either exits with an
    error or blocks indefinitely.

    VIGOR_LOG_ASKPASS: "0" never use a dialog, "1" use the best available
    helper, any other value is the helper to run (a bare name is resolved
    through PATH, as ssh-add itself would resolve it).
    """
    opt_in = os.environ.get("VIGOR_LOG_ASKPASS")
    if opt_in is not None:
        if opt_in in ("", "0"):
            return None
        if opt_in == "1":
            return default_askpass()
        path = (opt_in if os.path.dirname(opt_in)
                else shutil.which(opt_in))
        if path and os.access(path, os.X_OK):
            return path
        print(f"warning: VIGOR_LOG_ASKPASS={opt_in!r} is not an executable; "
              "falling back to the terminal prompt", file=sys.stderr)
        return None
    if terminal_usable():
        return None
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return None
    return default_askpass()


def default_askpass() -> str | None:
    """Best available GUI helper: an explicit SSH_ASKPASS, else a known one."""
    env = os.environ.get("SSH_ASKPASS", "")
    if env and os.access(env, os.X_OK):
        return env
    for name in ASKPASS_CANDIDATES:
        path = shutil.which(name)
        if path:
            return path
    return None


def _single_shot_askpass(real_helper: str) -> str | None:
    """Wrap a GUI helper so it is asked at most once, then fails.

    ssh-add retries a rejected passphrase forever when the answer arrives from
    an askpass helper, re-invoking it several times a second. Without a cap a
    single mistyped passphrase produces thousands of dialogs until our timeout.
    The wrapper answers once and exits non-zero afterwards, which makes
    ssh-add give up immediately; the terminal path needs no such cap because
    ssh-add limits typed attempts to three.
    """
    try:
        d = tempfile.mkdtemp(prefix="vigor-askpass-")
    except OSError:
        return None
    script = os.path.join(d, "askpass")
    marker = os.path.join(d, "asked")
    try:
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\n"
                     f'if [ -e "{marker}" ]; then exit 1; fi\n'
                     f'printf "" > "{marker}"\n'
                     f'exec "{real_helper}" "$@"\n')
        os.chmod(script, 0o700)
    except OSError:
        shutil.rmtree(d, ignore_errors=True)
        return None
    return script


def _reset_single_shot(wrapper: str) -> None:
    """Allow the wrapper to answer once more, for the next key."""
    marker = os.path.join(os.path.dirname(wrapper), "asked")
    try:
        os.unlink(marker)
    except OSError:
        pass


def _kill_group(proc: subprocess.Popen) -> None:
    """Kill ssh-add and the askpass helper it spawned.

    The helper is a grandchild, so terminating ssh-add alone would leave it
    running and reparented.
    """
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (OSError, ProcessLookupError):
        try:
            proc.kill()
        except OSError:
            pass


def agent_state() -> bool | None:
    """True: agent holds identities. False: empty agent. None: unreachable."""
    try:
        p = subprocess.run(["ssh-add", "-l"], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode == 0:
        return True
    return False if p.returncode == 1 else None


def start_agent() -> bool:
    """Start a private ssh-agent and adopt it; used when none is running.

    The agent is required only for the lifetime of this process, so it is
    terminated on exit. atexit alone cannot cover that: it does not run for
    SIGTERM or SIGHUP, which is how a stuck curses process is usually stopped,
    so the same cleanup is installed as a signal handler.
    """
    try:
        p = subprocess.run(["ssh-agent", "-s"], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return False
    if p.returncode != 0 or not p.stdout:
        return False
    vals = dict(re.findall(r"^(SSH_[A-Z_]+)=([^;\s]+)", p.stdout, re.M))
    if not vals.get("SSH_AUTH_SOCK"):
        return False
    os.environ.update(vals)
    pid = vals.get("SSH_AGENT_PID")
    if pid and pid.isdigit():
        _register_cleanup(int(pid))
    return True


def _register_cleanup(agent_pid: int) -> None:
    """Terminate our private ssh-agent on exit, including on SIGTERM/SIGHUP."""
    def stop(*_a) -> None:
        try:
            os.kill(agent_pid, signal.SIGTERM)
        except OSError:
            pass
    atexit.register(stop)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        try:
            # Nothing else in this program installs handlers for these, so the
            # handler stops the agent and then reproduces the default behaviour
            # to keep the usual exit status.
            def handler(signo, _frame, _stop=stop):
                _stop()
                signal.signal(signo, signal.SIG_DFL)
                os.kill(os.getpid(), signo)
            signal.signal(sig, handler)
        except (ValueError, OSError):
            # Not the main thread, or the signal is unavailable here; the
            # atexit handler still covers a normal exit.
            pass


def expand_ssh_tokens(value: str, remote_user: str, host: str) -> str:
    """Substitute the ssh_config percent-tokens in an IdentityFile value.

    `ssh -G` prints IdentityFile verbatim, so the tokens documented in
    ssh_config(5) survive into our copy and must be expanded here or the path
    can never exist. Tokens we cannot reproduce faithfully (%C, %f, %t, %T) are
    left as-is, which makes the path fail the existence check rather than
    silently resolve to something wrong.
    """
    hostname = socket.gethostname()
    replacements = {
        "d": os.path.expanduser(os.path.join("~", ".ssh")),
        "h": host, "n": host,
        "i": str(os.getuid()), "u": getpass.getuser(),
        "l": hostname, "L": hostname.split(".")[0],
        "r": remote_user,
    }
    out, i = [], 0
    while i < len(value):
        if value[i] == "%" and i + 1 < len(value):
            tok = value[i + 1]
            if tok == "%":
                out.append("%")
            elif tok in replacements:
                out.append(replacements[tok])
            else:
                out.append(value[i:i + 2])
            i += 2
        else:
            out.append(value[i])
            i += 1
    return os.path.expanduser("".join(out))


def keys_for_host(host: str) -> list[str]:
    """Existing private keys ssh would offer for `host`, in offer order."""
    keys: list[str] = []
    remote_user = getpass.getuser()
    try:
        p = subprocess.run(["ssh", "-G", host], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=15)
        if p.returncode == 0:
            entries: list[str] = []
            for line in p.stdout.splitlines():
                name, _, rest = line.partition(" ")
                value = rest.strip().strip('"')
                key = name.lower()
                if key == "user" and value:
                    remote_user = value
                elif key == "identityfile":
                    entries.append(value)
            # `IdentityFile none` is an explicit "offer no identity file".
            for value in entries:
                if value.lower() in ("", "none"):
                    continue
                path = expand_ssh_tokens(value, remote_user, host)
                if os.path.isfile(path) and path not in keys:
                    keys.append(path)
    except (OSError, subprocess.SubprocessError):
        pass
    if not keys:
        for name in DEFAULT_KEY_NAMES:
            path = os.path.expanduser(os.path.join("~/.ssh", name))
            if os.path.isfile(path) and path not in keys:
                keys.append(path)
    return keys


def ensure_agent_identities(host: str) -> bool:
    """Make sure ssh can authenticate `host` without ever prompting.

    ssh runs with BatchMode=yes and stdin from /dev/null, so it cannot ask for
    a key passphrase: it would submit an empty response and terminate with
    "Permission denied (publickey)". So the passphrase is collected here,
    before curses owns the terminal: typed on the terminal by default, or
    through a GUI helper only when no terminal can be typed into (see
    find_askpass).
    """
    state = agent_state()
    if state is True:
        return True
    if state is None:
        if os.environ.get("SSH_AUTH_SOCK"):
            print("warning: SSH_AUTH_SOCK is set but the agent is not "
                  "reachable; starting a private one", file=sys.stderr)
        if not start_agent():
            print("no ssh agent available: install openssh-client's "
                  "ssh-agent, or load a key yourself with\n"
                  "    eval $(ssh-agent) && ssh-add ~/.ssh/<key>",
                  file=sys.stderr)
            return False

    keys = keys_for_host(host)
    if not keys:
        print(f"No private key was found for {host}. Inspect the resolved "
              f"configuration with `ssh -G {host}`, or add an IdentityFile "
              f"entry for it to ~/.ssh/config.", file=sys.stderr)
        return False

    askpass = find_askpass()
    env = dict(os.environ)
    if askpass:
        print(f"Loading a key for {host}: enter the passphrase in the "
              f"{os.path.basename(askpass)} dialog.", file=sys.stderr)
    elif not terminal_usable():
        print(f"Loading a key for {host}: no terminal is available for a "
              f"passphrase prompt and no GUI helper was found. Load a key "
              f"yourself with `ssh-add ~/.ssh/<key>`, or set "
              f"VIGOR_LOG_ASKPASS=/path/to/helper.", file=sys.stderr)
        return False
    else:
        # SSH_ASKPASS_REQUIRE=force makes ssh-add use a dialog even with a
        # terminal, so both variables must go, together with the helper.
        env.pop("SSH_ASKPASS", None)
        env.pop("SSH_ASKPASS_REQUIRE", None)
        print(f"Loading a key for {host}; enter its passphrase if prompted:",
              file=sys.stderr)

    # ssh-add retries a rejected passphrase indefinitely, re-invoking the
    # helper each time, so the dialog path needs a helper that answers once and
    # then fails. The terminal path needs no cap: ssh-add allows three tries.
    wrapper = _single_shot_askpass(askpass) if askpass else None
    if wrapper:
        env["SSH_ASKPASS"] = wrapper
        env["SSH_ASKPASS_REQUIRE"] = "force"
    try:
        for key in keys:
            if wrapper:
                _reset_single_shot(wrapper)
            detail = ""
            try:
                if wrapper:
                    # The dialog answers, so stdin must not be read and the
                    # output can be captured for a precise error report. A new
                    # process group lets a timeout kill the helper too.
                    p = subprocess.Popen(["ssh-add", key],
                                         stdin=subprocess.DEVNULL, env=env,
                                         stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, text=True,
                                         start_new_session=True)
                    try:
                        out, errtext = p.communicate(timeout=LOAD_TIMEOUT)
                    except subprocess.TimeoutExpired:
                        _kill_group(p)
                        p.communicate()
                        raise
                    err = (errtext or out or "").strip().splitlines()
                    detail = err[-1] if err else ""
                else:
                    # ssh-add writes its prompt to /dev/tty and reads the
                    # answer from it. Capturing either would hide the prompt
                    # and look like a hang, so both stay attached.
                    p = subprocess.run(["ssh-add", key], env=env,
                                       timeout=LOAD_TIMEOUT)
            except subprocess.TimeoutExpired:
                print(f"  {key}: no passphrase received within "
                      f"{LOAD_TIMEOUT}s; the prompt could not be answered.",
                      file=sys.stderr)
                continue
            except OSError as e:
                print(f"  {key}: cannot run ssh-add: {e}", file=sys.stderr)
                continue
            if p.returncode == 0:
                print(f"  using {key}", file=sys.stderr)
                return True
            reason = ("passphrase rejected or dialog cancelled" if wrapper
                      else "ssh-add failed")
            print(f"  {key}: {reason}" + (f": {detail}" if detail else ""),
                  file=sys.stderr)
    finally:
        if wrapper:
            shutil.rmtree(os.path.dirname(wrapper), ignore_errors=True)

    print(f"No key could be loaded for {host}.", file=sys.stderr)
    if askpass:
        print("To enter the passphrase in the terminal instead of a dialog, "
              "set VIGOR_LOG_ASKPASS=0.", file=sys.stderr)
    return False

# --------------------------------------------------------------------------- #
# parsing
# --------------------------------------------------------------------------- #

# DrayOS syslog shape: "<Mon> <day> <hh:mm:ss> <router-ip> DrayTek: <msg>"
# The day field may be space padded, and the year is absent (plain syslog).
LINE_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>[\d.]+)\s+(?P<tag>\S+):\s?(?P<msg>.*)$"
)

MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

# "[FILTER][Block][LAN/RT->WAN, ...]" / "[MAC_BIND][Pass][...]" / "[Pass][...]"
BRACKET_RE = re.compile(r"^\[(?P<cat>[^\]]+)\]")
# firewall/MAC_BIND carry "@S:R=2:1, SRC:PORT->DST:PORT" with NO spaces
ADDR_TIGHT_RE = re.compile(
    r"(?P<src>[\d.]+):(?P<sport>\d+)->(?P<dst>[\d.]+):(?P<dport>\d+)")
# Portless form, used by ICMP blocks.
ADDR_NOPORT_RE = re.compile(r"(?P<src>[\d.]+)->(?P<dst>[\d.]+)")
# session lines use " SRC:PORT -> DST:PORT (TCP)" WITH spaces
ADDR_SPACED_RE = re.compile(
    r"(?P<src>[\d.]+):(?P<sport>\d+)\s*->\s*(?P<dst>[\d.]+):(?P<dport>\d+)")
DNS_RE = re.compile(r"DNS -> (?P<server>[\d.]+) inquire (?P<name>\S+)")
MAC_RE = re.compile(r"\(MAC=(?P<mac>[0-9A-Fa-f-]{17})\)")
# the LAN address that sits between "): " and " DNS ->"
DNS_SRC_RE = re.compile(r"\):\s*(?P<ip>[\d.]+)\s+DNS ->")
PROTO_RE = re.compile(r"\((?:TCP|UDP)\)")

CATEGORIES = ["FILTER", "DNS", "SESSION", "PPPOE", "ADSL", "MACBIND",
              "SYS", "OTHER"]

CAT_COLORS = {
    "FILTER": "red", "DNS": "cyan", "SESSION": "dim", "PPPOE": "yellow",
    "ADSL": "magenta", "MACBIND": "green", "SYS": "bold", "OTHER": "white",
}


@dataclass(slots=True)
class Rec:
    ts: float                 # epoch decoded from the router stamp
    arr: float                # local arrival epoch, when the line was received
    stamp: str                # router-reported "Dec 11 14:39:05"
    cat: str
    src: str
    dst: str
    name: str                 # DNS name, else ""
    mac: str                  # LAN MAC if the line carries one, else ""
    reboot: bool              # router clock unsynced, so shortly after boot
    note: str                 # compact remainder for display, without duplicates
    msg: str                  # message body
    raw: str


def classify(msg: str) -> tuple[str, str, str, str, str, str]:
    """Return (category, src, dst, name, mac, note) for a message body.

    `note` is what the viewer shows after the address columns: the address is
    stripped out so a row never repeats it.
    """
    mac = MAC_RE.search(msg)
    mac = mac.group("mac") if mac else ""

    if msg.startswith("["):
        m = BRACKET_RE.match(msg)
        tag = (m.group("cat") if m else "").upper()
        a = ADDR_TIGHT_RE.search(msg)
        if a:
            addrs = (f"{a.group('src')}:{a.group('sport')}",
                     f"{a.group('dst')}:{a.group('dport')}")
        else:
            a = ADDR_NOPORT_RE.search(msg)
            addrs = (a.group("src"), a.group("dst")) if a else ("", "")
        if tag == "FILTER":
            return ("FILTER", *addrs, "", mac, compact_bracket(msg, tag))
        if tag == "MAC_BIND":
            return ("MACBIND", *addrs, "", mac, compact_bracket(msg, tag))
        if tag == "DSL":
            return ("ADSL", "", "", "", mac, strip_sref(msg))
        # e.g. [Pass][Unknown DNS query type][Hostname=co.uk]
        h = re.search(r"Hostname=(?P<name>[^\]]+)", msg)
        name = h.group("name") if h else ""
        return ("SYS", "", "", name, mac, compact_bracket(msg, tag))

    if "DNS ->" in msg:
        d = DNS_RE.search(msg)
        s = DNS_SRC_RE.search(msg)
        name = d.group("name") if d else ""
        via = f"via {d.group('server')}" if d else ""
        return ("DNS", s.group("ip") if s else "", "", name, mac, via)

    if msg.startswith("Local User") and PROTO_RE.search(msg):
        a = ADDR_SPACED_RE.search(msg)
        src = f"{a.group('src')}:{a.group('sport')}" if a else ""
        dst = f"{a.group('dst')}:{a.group('dport')}" if a else ""
        proto = "UDP" if "(UDP)" in msg else "TCP"
        note = proto + (" close" if "close connection" in msg else " open")
        return ("SESSION", src, dst, "", mac, note)

    if "PPPoE" in msg[:40]:
        return ("PPPOE", "", "", "", mac, msg)
    if msg.startswith("ADSL_Status") or "[DSL]" in msg[:30]:
        # "[DSL] Status was switched:" lines are prefixed with the uptime.
        i = msg.find("[DSL]")
        return ("ADSL", "", "", "", mac, msg[i:] if i >= 0 else msg)
    return ("OTHER", "", "", "", mac, msg)


FLAGS_RE = re.compile(r"Flag=(?P<f>[A-Z]+)")
TLEN_RE = re.compile(r"TLen=(?P<t>\d+)")
DIRECTION_RE = re.compile(r"\[(?P<dir>[A-Z/]+->[A-Z/]+),")


def compact_bracket(msg: str, tag: str) -> str:
    """Summarise a [TAG][ACTION][DIR..][..] line for one display column."""
    parts = []
    action = re.match(r"\[[^\]]+\]\[([^\]]+)\]", msg)
    if action:
        parts.append(action.group(1))
    d = DIRECTION_RE.search(msg)
    if d:
        parts.append(d.group("dir"))
    for proto in ("TCP", "UDP", "ICMP"):
        if f"({proto})" in msg or f"[{proto}]" in msg:
            parts.append(proto)
            break
    f = FLAGS_RE.search(msg)
    if f:
        parts.append(f"Flag={f.group('f')}")
    t = TLEN_RE.search(msg)
    if t:
        parts.append(f"len={t.group('t')}")
    if not parts:
        # e.g. [Pass][Unknown DNS query type][Hostname=co.uk]
        inner = re.findall(r"\[([^\]]+)\]", msg)
        parts = [x for x in inner[1:] if "=" not in x] or inner
    return " ".join(parts)


def strip_sref(msg: str) -> str:
    """Drop the [@S:R=..] block, which the src->dst columns already show."""
    i = msg.find("[@S:R=")
    if i < 0:
        return msg
    j = msg.find("]", i)
    return (msg[:i] + msg[j + 1:]) if j > 0 else msg


def parse(raw: str, arr: float) -> Rec:
    """Parse one syslog line. `arr` is the local arrival time."""
    m = LINE_RE.match(raw)
    if not m:
        return Rec(arr, arr, "", "OTHER", "", "", "", "", False, raw.strip(),
                   raw.strip(), raw)
    # DrayOS embeds literal "#012"/"#015" instead of CR/LF in some messages.
    msg = m.group("msg").replace("#015", "").replace("#012", " ").strip()
    cat, src, dst, name, mac, note = classify(msg)
    stamp = f"{m.group('mon')} {int(m.group('day')):>2} {m.group('hms')}"
    # A Vigor logs "Jan  1 00:00:xx" until NTP syncs, so such lines are the
    # first ones out after a reboot — worth flagging for crash triage.
    reboot = (m.group('mon') == 'Jan' and m.group('day') == '1')
    return Rec(stamp_to_epoch(stamp, arr), arr, stamp, cat, src, dst, name,
               mac, reboot, note, msg, raw)


def stamp_to_epoch(stamp: str, now: float) -> float:
    """Best-effort epoch for a syslog stamp that carries no year.

    Syslog omits the year, so take the most recent month/day that is not in
    the future. A `Jan  1` stamp from a router whose clock has not synced yet
    therefore lands near the real reboot instead of a past January.
    """
    try:
        mon, rest = stamp.split(None, 1)
        day, hms = rest.split(None, 1)
        hh, mm, ss = (int(x) for x in hms.split(":"))
        m = MONTHS[mon]
    except (ValueError, KeyError):
        return now
    year = time.localtime(now).tm_year
    for y in (year, year - 1):
        try:
            e = time.mktime((y, m, int(day), hh, mm, ss, 0, 0, -1))
        except (OverflowError, ValueError):
            continue
        if e <= now + 3600:          # tolerate a small clock overshoot
            return e
    return now


# --------------------------------------------------------------------------- #
# readers
# --------------------------------------------------------------------------- #

class Reader(threading.Thread):
    """Stream one remote log file into `out` as (source, line, arrival_ts).

    `tail -F` supplies the seed lines and then the live tail, and follows the
    file across logrotate renames.
    """

    def __init__(self, source, remote_path, seed, out, host, stop):
        super().__init__(daemon=True, name=f"reader:{source}")
        self.source, self.remote_path = source, remote_path
        self.seed, self.out, self.host, self.stop = seed, out, host, stop
        self.error: str | None = None
        self.lines = 0
        self.proc: subprocess.Popen | None = None
        self._stderr: deque[str] = deque(maxlen=20)

    def run(self) -> None:
        tail = (f"tail -n {int(self.seed)} -F "
                f"{shlex.quote(self.remote_path)}")
        try:
            p = subprocess.Popen(["ssh", *SSH_OPTS, self.host, tail],
                                 stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE,
                                 encoding="utf-8", errors="replace",
                                 bufsize=1)
        except OSError as e:
            self.error = f"spawn ssh failed: {e}"
            return
        self.proc = p
        assert p.stdout is not None
        # stderr must be drained continuously: tail -F retries a missing file
        # forever, and a full 64 KiB pipe would block it and silently freeze us.
        threading.Thread(target=self._drain_stderr, args=(p,), daemon=True,
                         name=f"stderr:{self.source}").start()
        try:
            for line in p.stdout:
                if self.stop.is_set():
                    break
                line = line.rstrip("\n")
                if line:
                    self.lines += 1
                    self.out.put((self.source, line, time.time()))
        except (OSError, ValueError) as e:
            # raised when close() shuts the pipe under us during shutdown
            if not self.stop.is_set():
                self.error = f"read failed: {e}"
        finally:
            if not self.stop.is_set() and not self.error:
                rc = p.poll() if p.poll() is not None else p.wait()
                why = "; ".join(list(self._stderr)[-4:]).strip()
                if why:
                    self.error = why
                    # Match only the authentication form. `tail` runs remotely,
                    # so a plain "Permission denied" may instead mean the log
                    # file is unreadable, which a key hint would obscure.
                    lowered = why.lower()
                    if ("permission denied (publickey" in lowered
                            or "no mutual signature algorithm" in lowered):
                        self.error += (" -- authentication failed: load a key "
                                       "with `ssh-add ~/.ssh/<key>`, or rerun "
                                       "without --no-agent-load")
                elif rc:
                    self.error = (f"stream ended (ssh rc={rc}); confirm the key "
                                  f"is loaded in the ssh agent")
                else:
                    self.error = "stream ended (log file closed)"

    def _drain_stderr(self, p: subprocess.Popen) -> None:
        assert p.stderr is not None
        try:
            for line in p.stderr:
                line = line.rstrip("\n")
                if line:
                    self._stderr.append(line)
        except (OSError, ValueError):
            pass

    def close(self) -> None:
        """Terminate the ssh child and unblock a readline waiting on stdout.

        stop.set() alone cannot wake a thread parked in readline, so without
        this the child (and its remote `tail -F`) outlives us on a quiet log.
        """
        p = self.proc
        if p is None:
            return
        try:
            if p.poll() is None:
                p.terminate()
        except OSError:
            pass
        try:
            if p.stdout:
                p.stdout.close()
        except OSError:
            pass


class FileTailReader(threading.Thread):
    """Offline mode: read a local capture, optionally waiting for growth."""

    def __init__(self, source, path, seed, out, follow, stop):
        super().__init__(daemon=True, name=f"filereader:{source}")
        self.source, self.path = source, path
        self.seed, self.out, self.follow, self.stop = seed, out, follow, stop
        self.error: str | None = None
        self.lines = 0

    def run(self) -> None:
        try:
            with open(self.path, "r", errors="replace") as fh:
                lines = fh.readlines()
                for line in lines[-self.seed:]:
                    line = line.rstrip("\n")
                    if line:
                        self.lines += 1
                        self.out.put((self.source, line, time.time()))
                if not self.follow:
                    return
                fh.seek(0, os.SEEK_END)
                while not self.stop.is_set():
                    line = fh.readline()
                    if not line:
                        time.sleep(0.3)
                        continue
                    line = line.rstrip("\n")
                    if line:
                        self.lines += 1
                        self.out.put((self.source, line, time.time()))
        except OSError as e:
            self.error = str(e)


# --------------------------------------------------------------------------- #
# model
# --------------------------------------------------------------------------- #

class Model:
    """Ring buffer of records plus the filtered view over it."""

    def __init__(self, capacity: int = BUFFER_LINES):
        self.capacity = capacity
        self.buf: deque[Rec] = deque(maxlen=capacity)
        self.shown: list[int] = []    # indices into buf, ascending
        self.pattern: re.Pattern | None = None
        self.filter_text = ""
        self.hidden: set[str] = set()
        self.error: str | None = None
        self.total = 0
        self.counts: dict[str, int] = {c: 0 for c in CATEGORIES}
        self.rate_total = 0.0
        self.rate_shown = 0.0
        self._win_total = 0
        self._win_shown = 0
        self._win_start = time.time()

    def set_filter(self, text: str) -> str | None:
        """Install a regex filter. Returns an error string if invalid.

        An invalid pattern must leave the current filter untouched, otherwise a
        typo silently widens the view back to everything.
        """
        pat: re.Pattern | None = None
        if text:
            try:
                pat = re.compile(text, re.IGNORECASE)
            except re.error as e:
                return f"bad regex: {e}"
        self.pattern = pat
        self.filter_text = text
        self.rescan()
        return None

    def toggle_category(self, cat: str) -> None:
        if cat in self.hidden:
            self.hidden.discard(cat)
        else:
            self.hidden.add(cat)
        self.rescan()

    def only_category(self, cat: str) -> None:
        self.hidden = set(CATEGORIES) - {cat}
        self.rescan()

    def show_all(self) -> None:
        self.hidden = set()
        self.rescan()

    def _accept(self, r: Rec) -> bool:
        if r.cat in self.hidden:
            return False
        if self.pattern is None:
            return True
        return bool(self.pattern.search(r.raw))

    def add(self, recs: list[Rec]) -> None:
        if not recs:
            return
        if len(recs) > self.capacity:
            # A seed burst can be larger than the buffer; nothing older than
            # the newest window would survive anyway. This also guarantees
            # overflow <= len(self.buf), so the eviction loop below is safe.
            recs = recs[-self.capacity:]
        overflow = len(self.buf) + len(recs) - self.capacity
        if overflow > 0:
            for _ in range(overflow):
                old = self.buf.popleft()
                self.counts[old.cat] = max(self.counts.get(old.cat, 0) - 1, 0)
            self.shown = [i - overflow for i in self.shown if i >= overflow]
        for r in recs:
            self.buf.append(r)
            self.total += 1
            self._win_total += 1
            self.counts[r.cat] = self.counts.get(r.cat, 0) + 1
            if self._accept(r):
                self.shown.append(len(self.buf) - 1)
                self._win_shown += 1

    def rescan(self) -> None:
        self.shown = [i for i, r in enumerate(self.buf) if self._accept(r)]

    def tick_rates(self) -> None:
        now = time.time()
        dt = max(now - self._win_start, 1e-6)
        self.rate_total = self._win_total / dt
        self.rate_shown = self._win_shown / dt
        self._win_total = self._win_shown = 0
        self._win_start = now


# --------------------------------------------------------------------------- #
# UI
# --------------------------------------------------------------------------- #

# Some terminals (TERM=xterm in normal cursor mode) send CSI H / CSI F for
# HOME/END. curses only maps the terminfo form, so recognise these by hand.
CSI_KEYS = {(ord("["), ord("H")): "home", (ord("["), ord("F")): "end",
            (ord("O"), ord("H")): "home", (ord("O"), ord("F")): "end"}


def read_key(stdscr) -> str | int:
    """Return a curses key code, or 'home'/'end' for the CSI forms."""
    key = stdscr.getch()
    if key != 27:                       # not ESC
        return key
    # Drain the rest of the sequence without blocking.
    stdscr.nodelay(True)
    a, b = stdscr.getch(), stdscr.getch()
    return CSI_KEYS.get((a, b), 27)


HELP = ("/ filter  c/C cats  f pause  PgUp/PgDn  HOME/END (g/G)  t time  q quit")
# "!" marks a line recorded before the router clock synchronised, that is,
# shortly after a reboot. These entries are relevant when triaging an
# unexpected restart.


class UI:
    def __init__(self, stdscr, model: Model):
        self.s = stdscr
        self.m = model

        self.top = 0
        self.follow = True
        self.show_router_time = True
        self.status = ""
        self.status_until = 0.0
        self.colors: dict[str, int] = {}
        self._init_colors()

    def _init_colors(self) -> None:
        names = {"red": curses.COLOR_RED, "cyan": curses.COLOR_CYAN,
                 "dim": curses.COLOR_BLUE, "yellow": curses.COLOR_YELLOW,
                 "magenta": curses.COLOR_MAGENTA,
                 "green": curses.COLOR_GREEN,
                 "bold": curses.COLOR_WHITE, "white": curses.COLOR_WHITE}
        if not curses.has_colors():
            self.colors = {k: (curses.A_BOLD if k == "bold" else
                               curses.A_DIM if k == "dim" else curses.A_NORMAL)
                           for k in names}
            return
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            bg = curses.COLOR_BLACK
        for i, (name, fg) in enumerate(names.items(), 1):
            try:
                curses.init_pair(i, fg, bg)
            except curses.error:
                pass
            attr = curses.color_pair(i)
            if name == "dim":
                attr |= curses.A_DIM
            if name == "bold":
                attr |= curses.A_BOLD
            self.colors[name] = attr

    def flash(self, text: str, secs: float = 4.0) -> None:
        self.status, self.status_until = text, time.time() + secs

    def body_rows(self) -> int:
        return max(self.s.getmaxyx()[0] - self._header_rows() - 1, 1)

    def _header_rows(self) -> int:
        return 3 + (1 if self.m.error else 0) + \
               (1 if self.status and time.time() < self.status_until else 0)

    def _header_lines(self) -> list[tuple[str, int]]:
        m = self.m
        live = "PAUSED" if not self.follow else "LIVE"
        cats = " ".join(
            f"{c}:{m.counts.get(c, 0)}" if c not in m.hidden else f"[{c}]"
            for c in CATEGORIES)
        head = [
            (f" VIGOR LOGS  {live:<6}  "
             f"{time.strftime('%Y-%m-%d %H:%M:%S')}  "
             f"{m.rate_total:6.1f} ln/s  buffer {len(m.buf)}/{m.capacity}  ",
             curses.A_BOLD),
            (f" filter: {m.filter_text or '(none)'}  "
             f"shown {len(m.shown)}/{m.total} ({m.rate_shown:.1f}/s)  ",
             curses.A_DIM),
            (f" {cats}   ! = clock unsynced (recent reboot)  "
             f"time: {'router' if self.show_router_time else 'local arrival'}",
             curses.A_DIM),
        ]
        if m.error:
            head.append((f" STREAM: {m.error}", curses.A_BOLD))
        if self.status and time.time() < self.status_until:
            head.append((f" {self.status}", curses.A_REVERSE))
        return head

    def _row_text(self, r: Rec, width: int) -> str:
        """One screen row: time, category, addresses, name, note."""
        when = (r.stamp if self.show_router_time
                else time.strftime("%b %d %H:%M:%S", time.localtime(r.arr)))
        cols = [when, "!" if r.reboot else " ", f"{r.cat:<7}"]
        if r.src or r.dst:
            cols.append(f"{r.src} -> {r.dst}" if r.src and r.dst
                        else (r.src or r.dst))
        if r.name:
            cols.append(r.name)
        if r.note:
            cols.append(r.note)
        return " ".join(cols)[:width]

    def draw(self) -> None:
        h, w = self.s.getmaxyx()
        head = self._header_lines()
        self.s.erase()

        row = 0
        for text, attr in head:
            if row >= h - 1:
                break
            self.s.addnstr(row, 0, text.ljust(w - 1)[:w - 1], w - 1, attr)
            row += 1

        rows = max(h - row - 1, 0)
        shown = self.m.shown
        if rows and shown:
            start = max(0, min(self.top, len(shown) - rows))
            self.top = start
            end = min(start + rows, len(shown))
            for i, si in enumerate(range(start, end)):
                r = self.m.buf[shown[si]]
                attr = self.colors.get(CAT_COLORS.get(r.cat, "white"),
                                       curses.A_NORMAL)
                self.s.addnstr(row + i, 0, self._row_text(r, w - 1)
                               .ljust(w - 1)[:w - 1], w - 1, attr)
        elif rows and not shown:
            self.s.addnstr(row, 0, "  (no lines match — press c to unhide "
                                   "categories or / to change the filter)"
                           .ljust(w - 1)[:w - 1], w - 1, curses.A_DIM)

        pos = f" {min(self.top + 1, len(shown))}-{min(self.top + rows, len(shown))}" \
              f"/{len(shown)} {'live' if self.follow else 'paused'} "
        self.s.addnstr(h - 1, 0, f" {HELP} ".ljust(w - 1)[:w - 1],
                       w - 1, curses.A_REVERSE)
        self.s.addnstr(h - 1, max(w - len(pos) - 1, 0), pos[-(w - 1):],
                       len(pos[-(w - 1):]), curses.A_REVERSE)
        self.s.refresh()

    def prompt(self, title: str, initial: str = "") -> str | None:
        """Blocking line editor in the footer. None if aborted with ESC."""
        h, w = self.s.getmaxyx()
        self.s.nodelay(False)
        curses.echo()
        try:
            curses.curs_set(1)
        except curses.error:
            pass
        self.s.move(h - 1, 0)
        self.s.clrtoeol()
        self.s.addnstr(h - 1, 0, f"{title}{initial}"[:w - 1], w - 1)
        self.s.refresh()
        buf = list(initial)
        rc: str | None = ""
        while True:
            ch = self.s.getch()
            if ch in (10, 13):                       # Enter
                rc = "".join(buf)
                break
            if ch == 27:                             # ESC
                rc = None
                break
            if ch in (curses.KEY_BACKSPACE, 127, 8):
                if buf:
                    buf.pop()
            elif 32 <= ch < 127:
                buf.append(chr(ch))
            else:
                continue
            self.s.move(h - 1, 0)
            self.s.clrtoeol()
            self.s.addnstr(h - 1, 0, f"{title}{''.join(buf)}"[:w - 1], w - 1)
            self.s.refresh()
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        curses.noecho()
        self.s.nodelay(True)
        return rc

    def jump_end(self) -> None:
        self.top = max(len(self.m.shown) - self.body_rows(), 0)

    def scroll(self, delta: int) -> None:
        if delta < 0:
            self.follow = False
        self.top = max(0, min(self.top + delta,
                              max(len(self.m.shown) - 1, 0)))
        if delta > 0 and self.follow:
            self.jump_end()


# --------------------------------------------------------------------------- #
# main loop
# --------------------------------------------------------------------------- #

def build_readers(args, out, stop):
    if args.input:
        return [FileTailReader("events", args.input, args.seed, out,
                               follow=not args.no_follow, stop=stop)]
    sources = [EVENTS_LOG] + ([SESSIONS_LOG] if args.sessions else [])
    return [Reader(n, f"{args.remote_dir}/{n}", args.seed, out, args.host,
                   stop) for n in sources]


def run(stdscr, args) -> None:
    try:
        curses.curs_set(0)      # not all terminals can hide the cursor
    except curses.error:
        pass
    stdscr.nodelay(True)
    stdscr.keypad(True)

    if args.since:
        # Size the seed from the observed rate. Filtering on the log clock is
        # deliberately not applied afterwards: an unsynced router stamps fresh
        # lines "Jan  1", so a stamp cutoff would hide the post-reboot lines.
        args.seed = min(max(int(parse_duration(args.since) * OBSERVED_RATE),
                            10), MAX_SEED)

    model = Model()
    ui = UI(stdscr, model)
    if args.filter:
        err = model.set_filter(args.filter)
        if err:
            ui.flash(err)

    out: queue.Queue = queue.Queue()
    stop = threading.Event()
    readers = build_readers(args, out, stop)
    for r in readers:
        r.start()

    ui.jump_end()
    last_rate = time.time()

    try:
        while True:
            key = read_key(stdscr)
            if key in (ord("q"), ord("Q")):
                break
            if key == ord("/"):
                text = ui.prompt("filter (regex): ", model.filter_text)
                if text is not None:
                    err = model.set_filter(text.strip())
                    if err:
                        ui.flash(err)
                    ui.jump_end()
            elif key == ord("c"):
                vis = [c for c in CATEGORIES if c not in model.hidden]
                if vis:
                    model.toggle_category(vis[0])
                    ui.flash(f"hid {vis[0]}  (c cycles, C isolates)")
                else:
                    model.show_all()
                    ui.flash("all categories shown")
                ui.jump_end()
            elif key == ord("C"):
                vis = [c for c in CATEGORIES if c not in model.hidden]
                if vis:
                    model.only_category(vis[0])
                    ui.flash(f"only {vis[0]}  (c cycles, C isolates)")
                else:
                    model.show_all()
                ui.jump_end()
            elif key == ord("f"):
                ui.follow = not ui.follow
                if ui.follow:
                    ui.jump_end()
            elif key == ord("t"):
                ui.show_router_time = not ui.show_router_time
                ui.flash("time source: router clock"
                         if ui.show_router_time else
                         "time source: local arrival time")
            elif key == ord("r"):
                model.rescan()
                ui.flash("buffer rescanned")
            elif key in (curses.KEY_UP, ord("k")):
                ui.scroll(-1)
            elif key in (curses.KEY_DOWN, ord("j")):
                ui.scroll(1)
            elif key in (curses.KEY_PPAGE, ord("b")):
                ui.scroll(-ui.body_rows())
            elif key in (curses.KEY_NPAGE, ord(" ")):
                ui.scroll(ui.body_rows())
            elif key in (curses.KEY_HOME, "home", ord("g")):
                ui.top, ui.follow = 0, False
            elif key in (curses.KEY_END, "end", ord("G")):
                ui.follow = True
                ui.jump_end()

            # Drain the stream with a bounded budget so the UI stays smooth.
            recs: list[Rec] = []
            deadline = time.time() + 0.05
            while True:
                try:
                    source, line, ts = out.get_nowait()
                except queue.Empty:
                    break
                recs.append(parse(line, ts))
                if time.time() > deadline:
                    break
            if recs:
                at_bottom = ui.top + ui.body_rows() >= len(model.shown)
                model.add(recs)
                if ui.follow and (at_bottom or not model.shown):
                    ui.jump_end()

            for r in readers:
                if r.error and not model.error:
                    model.error = f"[{r.source}] {r.error}"

            if time.time() - last_rate >= 1.0:
                model.tick_rates()
                last_rate = time.time()

            ui.draw()
            time.sleep(0.08)
    finally:
        stop.set()
        # stop.set() cannot wake a thread parked in readline, so terminate the
        # ssh children explicitly or their remote `tail -F` outlives us.
        for r in readers:
            closer = getattr(r, "close", None)
            if closer:
                closer()


def parse_duration(dur: str) -> float:
    m = re.fullmatch(r"(\d+)\s*([smhd])", dur.strip())
    if not m:
        raise SystemExit(f"--since: expected e.g. 30m / 2h / 3d, got {dur!r}")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def main() -> int:
    ap = argparse.ArgumentParser(
        description="top-like interactive viewer for the Vigor syslog",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("KEYS", 1)[-1])
    ap.add_argument("--host", default=None,
                    help="ssh target for the log host, e.g. an ssh config "
                         "alias (or $VIGOR_LOG_HOST, or host= in "
                         f"{CONFIG_PATH})")
    ap.add_argument("-d", "--remote-dir", default=None,
                    help=f"remote log directory (or $VIGOR_LOG_DIR, or "
                         f"dir= in the config; default {REMOTE_DIR})")
    ap.add_argument("-s", "--sessions", action="store_true",
                    help="also follow vigor-sessions.log (high volume)")
    ap.add_argument("-n", "--seed", type=int, default=SEED_LINES,
                    help=f"lines to read back on start (default: {SEED_LINES}, "
                         f"max: {BUFFER_LINES})")
    ap.add_argument("--since", metavar="DUR",
                    help="seed a window like 30m/2h/3d, then follow")
    ap.add_argument("-f", "--filter", default=None,
                    help="start with this regex filter")
    ap.add_argument("--input", metavar="FILE",
                    help="offline: read a local captured log file")
    ap.add_argument("--no-follow", action="store_true",
                    help="with --input: do not wait for the file to grow")
    ap.add_argument("--no-agent-load", action="store_true",
                    help="do not load a key into the ssh agent; exit with an "
                         "error if no identity is available")
    args = ap.parse_args()

    if not 1 <= args.seed <= BUFFER_LINES:
        ap.error(f"--seed must be between 1 and {BUFFER_LINES} "
                 f"(the ring-buffer size); got {args.seed}")

    cfg = read_config_file()
    args.remote_dir = (args.remote_dir or os.environ.get("VIGOR_LOG_DIR")
                       or cfg.get("dir") or REMOTE_DIR).rstrip("/")

    if args.input:
        args.host = None
    else:
        args.host = resolve_host(args.host, cfg)
        if not args.host:
            ap.error(
                "no log host configured. Use --host <ssh-target>, or "
                "export VIGOR_LOG_HOST=<ssh-target>, or add "
                '"host = <ssh-target>" to ' + CONFIG_PATH + ".\n"
                "Defining an ssh config alias avoids recording credentials in "
                "shell history. To browse a captured file instead, use "
                "--input FILE.")
        if args.no_agent_load:
            # Presence of SSH_AUTH_SOCK proves nothing: a socket left by a dead
            # agent is indistinguishable from a live one until it is queried.
            state = agent_state()
            if state is None:
                ap.error("--no-agent-load was given but no ssh agent is "
                         "reachable, so a passphrase-protected key cannot be "
                         "used. Omit --no-agent-load to let this script load "
                         "the key, or load it yourself:\n"
                         "    eval $(ssh-agent) && ssh-add ~/.ssh/<key>")
            if state is False:
                print("warning: the ssh agent holds no identities, so only an "
                      "unprotected key can authenticate. Remove "
                      "--no-agent-load to load one.", file=sys.stderr)
        elif not ensure_agent_identities(args.host):
            ap.error("No usable ssh identity for "
                     f"{args.host!r}. Load a key yourself with "
                     "`ssh-add ~/.ssh/<key>`, or configure one with an "
                     f"`IdentityFile` entry (see `ssh -G {args.host}`).")

    try:
        curses.wrapper(run, args)
    except KeyboardInterrupt:
        pass
    except curses.error as e:
        print(f"curses error (terminal too small?): {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
