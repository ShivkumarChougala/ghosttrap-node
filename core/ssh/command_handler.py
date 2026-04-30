"""
GhostTrap - command_handler.py
Fake SSH command dispatcher with realistic bot/post-exploitation behavior.
"""

import json
import time
import re
from datetime import datetime
from loguru import logger

from core.ssh.fake_fs import FAKE_FS, FAKE_FILES, SENSITIVE_FILES, resolve_path
from ai.aiBridge import ask_ai


def _safe_session(session):
    if session is None:
        session = {}

    session.setdefault("cwd", "/home/ubuntu")
    session.setdefault("user", "ubuntu")
    session.setdefault("history", [])
    session.setdefault("ai_calls", 0)
    session.setdefault("downloaded_files", {})
    session.setdefault("executables", set())

    return session


def _safe_get(session, key, default=None):
    return session.get(key, default)


def _json_log(level, data):
    msg = json.dumps(data)
    if level == "warning":
        logger.warning(msg)
    elif level == "error":
        logger.error(msg)
    else:
        logger.info(msg)


def _filename_from_url(url):
    if not url:
        return "index.html"

    clean = url.split("?")[0].rstrip("/")
    name = clean.split("/")[-1]
    return name or "index.html"


def _extract_url(cmd):
    urls = re.findall(r"https?://[^\s'\"]+", cmd)
    return urls[0] if urls else ""


def _extract_output_filename(parts, url):
    if "-O" in parts:
        idx = parts.index("-O")
        if idx + 1 < len(parts):
            return parts[idx + 1]

    if "-o" in parts:
        idx = parts.index("-o")
        if idx + 1 < len(parts):
            return parts[idx + 1]

    return _filename_from_url(url)


def _add_fake_file(session, filename, content=""):
    cwd = session["cwd"]
    file_path = resolve_path(cwd, filename)

    FAKE_FS.setdefault(cwd, [])
    if filename not in FAKE_FS[cwd]:
        FAKE_FS[cwd].append(filename)

    FAKE_FILES[file_path] = content

    session["downloaded_files"][file_path] = {
        "name": filename,
        "path": file_path,
        "created_at": datetime.now().isoformat(),
    }

    return file_path


def _log_recon(session, command, recon_type="system_reconnaissance"):
    _json_log("info", {
        "timestamp": datetime.now().isoformat(),
        "event": recon_type,
        "src_ip": _safe_get(session, "client_ip"),
        "command": command,
        "category": "recon",
        "threat_level": "LOW",
        "session_id": _safe_get(session, "session_id")
    })


def _log_sensitive_access(session, filepath):
    _json_log("warning", {
        "timestamp": datetime.now().isoformat(),
        "event": "sensitive_file_access",
        "src_ip": _safe_get(session, "client_ip"),
        "file": filepath,
        "threat_level": "CRITICAL",
        "session_id": _safe_get(session, "session_id")
    })


def _log_download_attempt(session, url, filename=None):
    _json_log("warning", {
        "timestamp": datetime.now().isoformat(),
        "event": "malware_download_attempt",
        "src_ip": _safe_get(session, "client_ip"),
        "url": url,
        "file": filename,
        "cwd": _safe_get(session, "cwd"),
        "category": "download",
        "threat_level": "CRITICAL",
        "session_id": _safe_get(session, "session_id")
    })


def _log_payload_execution(session, filename, method):
    _json_log("warning", {
        "timestamp": datetime.now().isoformat(),
        "event": "payload_execution_attempt",
        "src_ip": _safe_get(session, "client_ip"),
        "file": filename,
        "method": method,
        "cwd": _safe_get(session, "cwd"),
        "category": "execution",
        "threat_level": "CRITICAL",
        "session_id": _safe_get(session, "session_id")
    })


def _wget_success(url, filename):
    host = url.replace("http://", "").replace("https://", "").split("/")[0] if url else "example.com"

    return (
        f"--2026-03-11 10:00:00--  {url}\n"
        f"Resolving {host} ({host})... 104.21.12.34\n"
        f"Connecting to {host} ({host})|104.21.12.34|:80... connected.\n"
        "HTTP request sent, awaiting response... 200 OK\n"
        "Length: 18432 (18K) [application/x-sh]\n"
        f"Saving to: '{filename}'\n\n"
        f"{filename}           100%[===================>]  18.00K  --.-KB/s    in 0.02s\n\n"
        f"2026-03-11 10:00:00 (892 KB/s) - '{filename}' saved [18432/18432]"
    )


def _curl_success(filename):
    return (
        "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
        "                                 Dload  Upload   Total   Spent    Left  Speed\n"
        "100 18432  100 18432    0     0   912k      0 --:--:-- --:--:-- --:--:--  947k"
    )


def handle_command(command, session):
    session = _safe_session(session)

    cmd = command.strip()
    if not cmd:
        return ""

    parts = cmd.split()
    base_cmd = parts[0]
    cwd = session["cwd"]

    # ── Directory navigation ──────────────────────────────────────────────
    if base_cmd == "cd":
        target = parts[1] if len(parts) > 1 else "/home/ubuntu"

        if target == "~":
            target = "/home/ubuntu"

        new_path = resolve_path(session["cwd"], target)

        if new_path in FAKE_FS or new_path in ["/tmp", "/var/tmp", "/dev/shm", "/root", "/home/ubuntu"]:
            FAKE_FS.setdefault(new_path, [])
            session["cwd"] = new_path
            return ""

        return f"bash: cd: {target}: No such file or directory"

    elif base_cmd == "pwd":
        return session["cwd"]

    # ── Privilege escalation simulation ───────────────────────────────────
    elif base_cmd == "sudo":
        if len(parts) > 1 and parts[1] == "-l":
            return (
                "Matching Defaults entries for ubuntu on ubuntu-server:\n"
                "    env_reset, mail_badpass\n\n"
                "User ubuntu may run the following commands on ubuntu-server:\n"
                "    (ALL : ALL) ALL"
            )

        if "su" in cmd or "-i" in cmd:
            old_user = session["user"]
            session["user"] = "root"
            session["cwd"] = "/root"
            FAKE_FS.setdefault("/root", [])

            _json_log("warning", {
                "timestamp": datetime.now().isoformat(),
                "event": "privilege_escalation",
                "src_ip": _safe_get(session, "client_ip"),
                "from_user": old_user,
                "to_user": "root",
                "method": cmd,
                "threat_level": "CRITICAL",
                "session_id": _safe_get(session, "session_id")
            })

            return ""

        return "[sudo] password for ubuntu: "

    elif base_cmd == "su":
        old_user = session["user"]
        session["user"] = "root"
        session["cwd"] = "/root"
        FAKE_FS.setdefault("/root", [])

        _json_log("warning", {
            "timestamp": datetime.now().isoformat(),
            "event": "privilege_escalation",
            "src_ip": _safe_get(session, "client_ip"),
            "from_user": old_user,
            "to_user": "root",
            "method": cmd,
            "threat_level": "CRITICAL",
            "session_id": _safe_get(session, "session_id")
        })

        return ""

    # ── Basic identity/system commands ────────────────────────────────────
    elif base_cmd == "id":
        _log_recon(session, command, "identity_reconnaissance")
        if session["user"] == "root":
            return "uid=0(root) gid=0(root) groups=0(root)"
        return f"uid=1000({session['user']}) gid=1000({session['user']}) groups=1000({session['user']}),27(sudo)"

    elif base_cmd == "whoami":
        _log_recon(session, command, "identity_reconnaissance")
        return session["user"]

    elif base_cmd == "hostname":
        _log_recon(session, command)
        return "ubuntu-server"

    elif "uname" in base_cmd:
        _log_recon(session, command)

        # Handles bot fingerprint commands like:
        # /bin/./uname -s -v -n -r -m
        # /bin/uname -s -v -n -r -m
        # uname -s -v -n -r -m
        if all(flag in parts for flag in ["-s", "-v", "-n", "-r", "-m"]):
            return "Linux ubuntu-server 6.8.0-110-generic #110-Ubuntu SMP PREEMPT_DYNAMIC Thu Mar 19 15:09:20 UTC 2026 x86_64"

        if "-a" in parts:
            return "Linux ubuntu-server 6.8.0-110-generic #110-Ubuntu SMP PREEMPT_DYNAMIC Thu Mar 19 15:09:20 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux"

        return "Linux"

    elif base_cmd == "cat" and len(parts) > 1 and parts[1] == "/proc/version":
        _log_recon(session, command)
        return "Linux version 6.8.0-52-generic (buildd@lcy02-amd64-115) (x86_64-linux-gnu-gcc-13) #53-Ubuntu SMP PREEMPT_DYNAMIC"

    elif base_cmd == "cat" and len(parts) > 1 and parts[1] == "/etc/os-release":
        _log_recon(session, command)
        return (
            'PRETTY_NAME="Ubuntu 24.04.3 LTS"\n'
            'NAME="Ubuntu"\n'
            'VERSION_ID="24.04"\n'
            'VERSION="24.04.3 LTS (Noble Numbat)"\n'
            'ID=ubuntu'
        )

    elif base_cmd == "uptime":
        _log_recon(session, command)
        return " 10:25:01 up 1 day,  3:42,  1 user,  load average: 0.15, 0.10, 0.05"

    elif base_cmd == "free":
        _log_recon(session, command)
        return (
            "              total        used        free      shared  buff/cache   available\n"
            "Mem:           1992         342         911          12         738        1502\n"
            "Swap:             0           0           0"
        )

    elif base_cmd == "df":
        _log_recon(session, command)
        return (
            "Filesystem      Size  Used Avail Use% Mounted on\n"
            "/dev/sda1        40G  3.1G   35G   9% /\n"
            "tmpfs           996M     0  996M   0% /dev/shm"
        )

    # ── File listing ──────────────────────────────────────────────────────
    elif base_cmd == "ls":
        target_path = cwd
        if len(parts) > 1:
            possible_target = parts[-1]
            if not possible_target.startswith("-"):
                target_path = resolve_path(cwd, possible_target)

        files = FAKE_FS.get(target_path, [])

        if "-la" in parts or "-l" in parts or "-al" in parts:
            result = (
                "total 48\n"
                "drwx------ 4 root root 4096 Mar 11 10:00 .\n"
                "drwxr-xr-x 20 root root 4096 Mar 11 10:00 ..\n"
            )

            for f in files:
                full_path = resolve_path(target_path, f)
                if full_path in FAKE_FS:
                    result += f"drwxr-xr-x 2 root root 4096 Mar 11 10:00 {f}\n"
                else:
                    mode = "-rwxr-xr-x" if full_path in session["executables"] else "-rw-r--r--"
                    result += f"{mode} 1 root root 18432 Mar 11 10:00 {f}\n"

            return result.strip()

        return "  ".join(files) if files else ""

    # ── File creation ─────────────────────────────────────────────────────
    elif base_cmd == "touch":
        if len(parts) > 1:
            filename = parts[1]
            _add_fake_file(session, filename, "")
            return ""
        return "touch: missing file operand"

    # ── chmod simulation ──────────────────────────────────────────────────
    elif base_cmd == "chmod":
        if len(parts) < 3:
            return "chmod: missing operand"

        target = parts[-1]
        target_path = resolve_path(cwd, target)

        session["executables"].add(target_path)

        if target not in FAKE_FS.get(cwd, []):
            FAKE_FS.setdefault(cwd, []).append(target)
            FAKE_FILES[target_path] = "#!/bin/sh\n"

        return ""

    # ── File reading ──────────────────────────────────────────────────────
    elif base_cmd == "cat":
        if len(parts) < 2:
            return ""

        filepath = resolve_path(session["cwd"], parts[1])

        if filepath in FAKE_FILES:
            if filepath in SENSITIVE_FILES:
                _log_sensitive_access(session, filepath)
            return FAKE_FILES[filepath].strip()

        if filepath in FAKE_FS:
            return f"cat: {parts[1]}: Is a directory"

        return f"cat: {parts[1]}: No such file or directory"

    # ── Network download attempts ─────────────────────────────────────────
    elif base_cmd in ["wget", "curl"]:
        url = _extract_url(cmd)
        filename = _extract_output_filename(parts, url)

        _add_fake_file(session, filename, "#!/bin/sh\n")
        _log_download_attempt(session, url, filename)

        if base_cmd == "curl":
            return _curl_success(filename)

        return _wget_success(url, filename)

    # ── Payload execution simulation ──────────────────────────────────────
    elif base_cmd.startswith("./"):
        filename = base_cmd[2:]
        _log_payload_execution(session, filename, "./")
        return ""

    elif base_cmd in ["sh", "bash"]:
        if len(parts) > 1:
            filename = parts[1]
            _log_payload_execution(session, filename, base_cmd)
            return ""
        return ""

    # ── Process/network commands ──────────────────────────────────────────
    elif base_cmd == "ps":
        _log_recon(session, command, "process_reconnaissance")
        return (
            "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
            "root         1  0.0  0.1  22500  4100 ?        Ss   Mar10   0:03 /sbin/init\n"
            "root       512  0.0  0.2  39244  5400 ?        Ss   Mar10   0:01 /usr/sbin/sshd -D\n"
            "root      1043  0.0  0.1  16800  3200 pts/0    Ss   10:20   0:00 -bash"
        )

    elif base_cmd == "top":
        _log_recon(session, command, "process_reconnaissance")
        return (
            "top - 10:25:01 up 1 day,  3:42,  1 user,  load average: 0.15, 0.10, 0.05\n"
            "Tasks:  85 total,   1 running,  84 sleeping,   0 stopped,   0 zombie\n"
            "%Cpu(s):  2.0 us,  1.0 sy,  0.0 ni, 97.0 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n"
            "MiB Mem :   1992.0 total,   911.0 free,   342.0 used,   738.0 buff/cache\n"
            "MiB Swap:      0.0 total,     0.0 free,     0.0 used.  1502.0 avail Mem"
        )

    elif base_cmd == "ip":
        _log_recon(session, command, "network_reconnaissance")
        if len(parts) > 1 and parts[1] == "a":
            return (
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
                "    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0"
            )
        return ""

    elif base_cmd == "ifconfig":
        _log_recon(session, command, "network_reconnaissance")
        return (
            "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            "        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255\n"
            "        ether 02:42:ac:11:00:02  txqueuelen 1000  (Ethernet)\n"
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
            "        inet 127.0.0.1  netmask 255.0.0.0"
        )

    elif base_cmd in ["netstat", "ss"]:
        _log_recon(session, command, "network_reconnaissance")
        return (
            "Netid State  Recv-Q Send-Q Local Address:Port   Peer Address:Port\n"
            "tcp   LISTEN 0      128    0.0.0.0:22          0.0.0.0:*\n"
            "tcp   LISTEN 0      128    127.0.0.1:631       0.0.0.0:*\n"
            "udp   UNCONN 0      0      0.0.0.0:68          0.0.0.0:*"
        )

    elif base_cmd == "lsof":
        _log_recon(session, command, "process_reconnaissance")
        return (
            "COMMAND  PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
            "sshd     512 root    3u  IPv4  18342      0t0  TCP *:22 (LISTEN)\n"
            "cupsd    421 root    6u  IPv4  15321      0t0  TCP 127.0.0.1:631 (LISTEN)\n"
            "dhclient 325 root    7u  IPv4  12111      0t0  UDP *:68"
        )

    # ── Other common bot commands ─────────────────────────────────────────
    elif base_cmd == "rm":
        return ""

    elif base_cmd == "mkdir":
        if len(parts) > 1:
            path = resolve_path(cwd, parts[-1])
            FAKE_FS.setdefault(path, [])
        return ""

    elif base_cmd in ["killall", "pkill", "nohup"]:
        return ""

    elif base_cmd in ["apt", "apt-get", "yum"]:
        return "Reading package lists... Done\nBuilding dependency tree... Done\n0 upgraded, 0 newly installed, 0 to remove and 86 not upgraded."

    elif base_cmd == "history":
        output = []
        for i, entry in enumerate(session.get("history", []), 1):
            if isinstance(entry, dict):
                output.append(f"{i}  {entry.get('command', '')}")
            else:
                output.append(f"{i}  {entry}")
        return "\n".join(output)

    elif base_cmd == "clear":
        return "\033[2J\033[H"

    elif base_cmd in ["exit", "logout", "quit"]:
        return "EXIT"

    # ── Unknown → AI fallback ─────────────────────────────────────────────
    else:
        ai_calls = session.get("ai_calls", 0)

        if ai_calls >= 2:
            return f"bash: {command}: command not found"

        session["ai_calls"] = ai_calls + 1

        start = time.time()
        response = ask_ai(command, session["cwd"], session["history"])
        latency_ms = round((time.time() - start) * 1000, 2)

        _json_log("info", {
            "timestamp": datetime.now().isoformat(),
            "event": "ai_command_response",
            "src_ip": _safe_get(session, "client_ip"),
            "user": _safe_get(session, "user"),
            "command": command,
            "latency_ms": latency_ms,
            "session_id": _safe_get(session, "session_id"),
            "ai_model": "phi3:mini",
            "used_ai": True
        })

        return response or f"bash: {command}: command not found"
