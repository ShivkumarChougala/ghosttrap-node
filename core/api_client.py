import os
import requests
from dotenv import load_dotenv

load_dotenv()

API_BASE_URL = os.getenv("API_BASE_URL", "").rstrip("/")
API_TIMEOUT = int(os.getenv("API_TIMEOUT", "5"))
API_TOKEN = os.getenv("GHOSTTRAP_INGEST_TOKEN", "")


def _post(path: str, payload: dict):
    if not API_BASE_URL:
        raise RuntimeError("API_BASE_URL is not set")

    if not API_TOKEN:
        raise RuntimeError("GHOSTTRAP_INGEST_TOKEN is not set")

    url = f"{API_BASE_URL}{path}"
    headers = {
        "X-GhostTrap-Token": API_TOKEN
    }

    response = requests.post(
        url,
        json=payload,
        headers=headers,
        timeout=API_TIMEOUT
    )

    response.raise_for_status()

    if response.content:
        try:
            return response.json()
        except Exception:
            return {"status": "ok", "text": response.text}

    return {"status": "ok"}


def create_session_api(session: dict):
    return _post("/api/v1/ingest/sessions", {
        "session_id": session["session_id"],
        "client_ip": session.get("client_ip") or session.get("src_ip"),
        "user": session["user"],
        "start_time": session["start_time"].isoformat()
        if hasattr(session["start_time"], "isoformat")
        else session["start_time"],
        "ai_calls": session.get("ai_calls", 0),

        "sensor_id": os.getenv("SENSOR_ID", "unknown-sensor"),
        "sensor_country": os.getenv("SENSOR_COUNTRY", "Unknown"),
        "sensor_region": os.getenv("SENSOR_REGION", "Unknown"),
        "sensor_provider": os.getenv("SENSOR_PROVIDER", "Unknown"),
    })


def log_login_attempt_api(session_id, src_ip, username, password, attempt_number, success=False):
    return _post("/api/v1/ingest/login-attempts", {
        "session_id": session_id,
        "src_ip": src_ip,
        "username": username,
        "password": password,
        "attempt_number": attempt_number,
        "success": success,
    })


def log_command_api(session_id, src_ip, command, output=None, cwd=None):
    return _post("/api/v1/ingest/commands", {
        "session_id": session_id,
        "src_ip": src_ip,
        "command": command,
        "output": output,
        "cwd": cwd,
    })


def end_session_api(session: dict):
    return _post(f"/api/v1/ingest/sessions/{session['session_id']}/end", {
        "session_id": session["session_id"],
        "user": session["user"],
        "start_time": session["start_time"].isoformat()
        if hasattr(session["start_time"], "isoformat")
        else session["start_time"],
        "ai_calls": session.get("ai_calls", 0),
        "history": session.get("history", []),
    })
