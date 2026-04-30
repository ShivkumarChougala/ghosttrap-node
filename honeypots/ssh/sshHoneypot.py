import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

import socket
import threading
import uuid
import paramiko
import re
import time
import random

from datetime import datetime
from loguru import logger

from core.ssh.shell_input import run_shell
from core.ssh.command_handler import handle_command

from core.api_client import (
    create_session_api,
    log_login_attempt_api,
    log_command_api,
    end_session_api,
)


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HOST_KEY = paramiko.RSAKey(filename=os.path.join(BASE_DIR, "server.key"))
FAKE_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"

logger.add("/opt/ghosttrap/ssh_honeypot.log", rotation="10 MB")


def ensure_session_created(session):
    if session.get("created"):
        return

    try:
        create_session_api(session)
        session["created"] = True

        logger.info({
            "event": "session_created_api",
            "session_id": session["session_id"],
            "src_ip": session["client_ip"],
            "fake_user": session["user"],
            "honeypot": "ssh",
            "vm": "ubuntu",
            "sensor_id": session.get("sensor_id"),
        })

    except Exception as e:
        logger.error(f"create_session_api failed: {e}")
        session["created"] = False


def run_command_handler(command, session):
    try:
        return handle_command(command, session)
    except TypeError:
        return handle_command(command)


def parse_command_chain(command):
    if not command:
        return []

    parts = re.split(r"\s*(?:&&|;|\|\|)\s*", command)
    return [p.strip() for p in parts if p.strip()]


def normalize_output(output):
    if output is None:
        return ""

    if isinstance(output, bytes):
        return output.decode(errors="ignore")

    return str(output)


def save_command(session, command, output=None):
    output_text = normalize_output(output)

    command_record = {
        "command": command,
        "response": output_text,
        "cwd": session.get("cwd", "/home/ubuntu"),
        "timestamp": datetime.now().isoformat(),
    }

    session["history"].append(command_record)

    try:
        log_command_api(
            session_id=session["session_id"],
            src_ip=session["client_ip"],
            command=command,
            output=output_text,
            cwd=session.get("cwd", "/home/ubuntu"),
        )
    except Exception as e:
        logger.error(f"log_command_api failed: {e}")


def realistic_delay():
    time.sleep(random.uniform(0.2, 1.1))


class FakeSSHServer(paramiko.ServerInterface):
    def __init__(self, client_ip, session):
        self.client_ip = client_ip
        self.session = session
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED

        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        self.session["attempt_count"] += 1
        self.session["user"] = username

        # Easy entry honeypot mode: allow first password.
        success = self.session["attempt_count"] >= 1

        ensure_session_created(self.session)

        logger.info({
            "timestamp": datetime.now().isoformat(),
            "event": "ssh_login_attempt",
            "src_ip": self.client_ip,
            "fake_user": self.session["user"],
            "username": username,
            "password": password,
            "attempt": self.session["attempt_count"],
            "success": success,
            "honeypot": "ssh",
            "vm": "ubuntu",
            "session_id": self.session["session_id"],
        })

        try:
            log_login_attempt_api(
                session_id=self.session["session_id"],
                src_ip=self.client_ip,
                username=username,
                password=password,
                attempt_number=self.session["attempt_count"],
                success=success,
            )
        except Exception as e:
            logger.error(f"log_login_attempt_api failed: {e}")

        print(
            f"[!] Attempt {self.session['attempt_count']} from "
            f"{self.client_ip} → {username}:{password} success={success}"
        )

        if success:
            print(f"[LETTING IN] {self.client_ip} — GhostTrap shell active")
            return paramiko.AUTH_SUCCESSFUL

        return paramiko.AUTH_FAILED

    def check_channel_shell_request(self, channel):
        self.session["shell_requested"] = True
        self.event.set()

        logger.info({
            "event": "ssh_shell_request",
            "src_ip": self.client_ip,
            "session_id": self.session["session_id"],
        })

        return True

    def check_channel_exec_request(self, channel, command):
        cmd = command.decode(errors="ignore") if isinstance(command, bytes) else str(command)

        self.session["exec_requested"] = True
        self.session["exec_command"] = cmd
        self.event.set()

        logger.info({
            "event": "ssh_exec_request",
            "src_ip": self.client_ip,
            "command": cmd,
            "session_id": self.session["session_id"],
        })

        return True

    def check_channel_pty_request(
        self,
        channel,
        term,
        width,
        height,
        pixelwidth,
        pixelheight,
        modes,
    ):
        self.session["pty_requested"] = True
        return True

    def generate_ubuntu_banner(self):
        now = datetime.utcnow().strftime("%a %b %d %I:%M:%S %p UTC %Y")

        return f"""Welcome to Ubuntu 24.04.3 LTS (GNU/Linux 6.8.0-52-generic x86_64)

 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/pro

 System information as of {now}

  System load:             0.08
  Usage of /:              14.2% of 24.00GB
  Memory usage:            23%
  Swap usage:              0%
  Processes:               121
  Users logged in:         1
  IPv4 address for enp0s3: 10.0.2.15

Expanded Security Maintenance for Applications is not enabled.

86 updates can be applied immediately.
31 of these updates are standard security updates.
To see these additional updates run: apt list --upgradable

Last login: Fri Mar 13 20:13:21 2026 from 192.168.56.1""".strip()


def handle_client(client_socket, client_ip):
    session = {
        "client_ip": client_ip,
        "src_ip": client_ip,
        "cwd": "/home/ubuntu",
        "user": "ubuntu",
        "attempt_count": 0,
        "history": [],
        "session_id": str(uuid.uuid4()),
        "start_time": datetime.now(),
        "ai_calls": 0,
        "created": False,
        "shell_requested": False,
        "exec_requested": False,
        "exec_command": None,
        "pty_requested": False,

        "sensor_id": os.getenv("SENSOR_ID", "vps-unknown"),
        "sensor_country": os.getenv("SENSOR_COUNTRY"),
        "sensor_region": os.getenv("SENSOR_REGION"),
        "sensor_provider": os.getenv("SENSOR_PROVIDER"),
    }

    transport = None

    try:
        transport = paramiko.Transport(client_socket)
        transport.local_version = FAKE_BANNER
        transport.add_server_key(HOST_KEY)

        server = FakeSSHServer(client_ip, session)
        transport.start_server(server=server)

        channel = transport.accept(30)

        if channel is None:
            logger.info(f"No channel opened by {client_ip}")
            return

        server.event.wait(10)

        if session.get("exec_requested"):
            ensure_session_created(session)

            raw_cmd = session.get("exec_command") or ""
            print(f"[EXEC COMMAND] {client_ip} → {raw_cmd}")

            commands = parse_command_chain(raw_cmd)
            if not commands:
                commands = [raw_cmd]

            combined_output = []

            for command in commands:
                realistic_delay()

                try:
                    output = run_command_handler(command, session)
                except Exception as e:
                    output = f"bash: {command}: command failed"
                    logger.error(f"Command handler failed for '{command}': {e}")

                output_text = normalize_output(output)
                save_command(session, command, output_text)

                if output_text and output_text != "EXIT":
                    combined_output.append(output_text)

            response = "\r\n".join(combined_output)

            try:
                if response:
                    channel.send((response + "\r\n").encode())
                channel.send_exit_status(0)
            except Exception as e:
                logger.error(f"Failed to send exec response: {e}")

            return

        if session.get("shell_requested"):
            ensure_session_created(session)

            banner = server.generate_ubuntu_banner()

            channel.send(b"\r\n")
            for line in banner.split("\n"):
                channel.send((line + "\r\n").encode())
            channel.send(b"\r\n")

            run_shell(channel, session, handle_command)
            return

        logger.info({
            "event": "no_shell_or_exec_request",
            "src_ip": client_ip,
            "session_id": session["session_id"],
        })

    except Exception as e:
        logger.error(f"Error with {client_ip}: {e}")

    finally:
        if session.get("created"):
            try:
                end_session_api(session)
            except Exception as e:
                logger.error(f"end_session_api failed: {e}")

        logger.info({
            "timestamp": datetime.now().isoformat(),
            "event": "session_ended",
            "src_ip": client_ip,
            "session_created": session.get("created"),
            "shell_requested": session.get("shell_requested"),
            "exec_requested": session.get("exec_requested"),
            "total_commands": len(session["history"]),
            "commands": session["history"],
            "duration": str(datetime.now() - session["start_time"]),
            "session_id": session["session_id"],
            "honeypot": "ssh",
            "vm": "ubuntu",
            "sensor_id": session.get("sensor_id"),
        })

        print(
            f"[SESSION ENDED] {client_ip} — "
            f"created={session.get('created')} "
            f"shell={session.get('shell_requested')} "
            f"exec={session.get('exec_requested')} "
            f"commands={len(session['history'])}"
        )

        if transport:
            transport.close()


def show_banner(port):
    print(r"""
   ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗████████╗ █████╗ ██████╗
  ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝╚══██╔══╝██╔══██╗██╔══██╗
  ██║  ███╗███████║██║   ██║███████╗   ██║      ██║   ███████║██████╔╝
  ██║   ██║██╔══██║██║   ██║╚════██║   ██║      ██║   ██╔══██║██╔═══╝
  ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║      ██║   ██║  ██║██║
   ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝╚═╝
    """)
    print("           GhostTrap AI SSH Honeypot\n")
    print(f"[+] PORT     : {port}")
    print("[+] MODE     : HIGH INTERACTION")
    print("[+] LOGGING  : CENTRAL API INGEST")
    print("[+] STATUS   : RUNNING")
    print("\n[*] Waiting for attackers...\n")


def start_honeypot(port=22):
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind(("0.0.0.0", port))
    server_socket.listen(100)

    show_banner(port)

    while True:
        client_socket, addr = server_socket.accept()
        client_ip = addr[0]

        print(f"[+] Connection from {client_ip}")

        threading.Thread(
            target=handle_client,
            args=(client_socket, client_ip),
            daemon=True,
        ).start()


if __name__ == "__main__":
    start_honeypot(port=22)
