from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl

import subprocess
import uuid
import requests
import time
import threading

from urllib.parse import urlparse


# ============================================================
# SCANOVA Sandbox API
# ============================================================

app = FastAPI(
    title="SCANOVA Sandbox API",
    version="2.1.0"
)


# ============================================================
# CORS
# ============================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# Docker Sandbox Configuration
# ============================================================

# IMPORTANT:
# This image exists locally and is the image we tested.
IMAGE_NAME = "scanova-sandbox-v2"

CONTAINER_NAME = "scanova-v2-session"

NOVNC_PORT = 6080
VNC_PORT = 5900


# ============================================================
# Session Security Configuration
# ============================================================

# Session expires after 15 minutes without heartbeat.
SESSION_TTL_SECONDS = 15 * 60


# ============================================================
# Active Session State
# ============================================================

ACTIVE_SESSION_ID = None
SESSION_LAST_ACTIVITY = None

SESSION_LOCK = threading.Lock()


# ============================================================
# Request Models
# ============================================================

class URLRequest(BaseModel):
    url: HttpUrl


# ============================================================
# URL Cleaning / Validation
# ============================================================

def clean_url(url: str) -> str:
    """
    Validate and normalize HTTP/HTTPS URLs.
    Also handles accidental Markdown-style URLs.
    """

    url = url.strip()

    # Handle:
    # [https://example.com](https://example.com)
    if url.startswith("[") and "](" in url and url.endswith(")"):
        try:
            url = url.split("](", 1)[1][:-1]
        except Exception:
            pass

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError(
            "Only HTTP and HTTPS URLs are allowed."
        )

    if not parsed.netloc:
        raise ValueError(
            "Invalid URL."
        )

    return url


# ============================================================
# Docker Helper
# ============================================================

def docker_run(command):

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:

        raise RuntimeError(
            result.stderr.strip()
            or "Docker command failed."
        )

    return result.stdout.strip()


# ============================================================
# Container Checks
# ============================================================

def container_exists():

    result = subprocess.run(
        [
            "docker",
            "ps",
            "-a",
            "--filter",
            f"name=^{CONTAINER_NAME}$",
            "--format",
            "{{.Names}}"
        ],
        capture_output=True,
        text=True
    )

    return CONTAINER_NAME in result.stdout.splitlines()


def container_running():

    result = subprocess.run(
        [
            "docker",
            "ps",
            "--filter",
            f"name=^{CONTAINER_NAME}$",
            "--format",
            "{{.Names}}"
        ],
        capture_output=True,
        text=True
    )

    return CONTAINER_NAME in result.stdout.splitlines()


# ============================================================
# Session Cleanup
# ============================================================

def cleanup_session():

    global ACTIVE_SESSION_ID
    global SESSION_LAST_ACTIVITY

    try:

        if container_exists():

            docker_run(
                [
                    "docker",
                    "rm",
                    "-f",
                    CONTAINER_NAME
                ]
            )

    except Exception:
        # Cleanup must never crash the API.
        pass

    finally:

        with SESSION_LOCK:

            ACTIVE_SESSION_ID = None
            SESSION_LAST_ACTIVITY = None


# ============================================================
# Session Watchdog
# ============================================================

def session_watchdog():

    global ACTIVE_SESSION_ID
    global SESSION_LAST_ACTIVITY

    while True:

        time.sleep(10)

        with SESSION_LOCK:

            if ACTIVE_SESSION_ID is None:
                continue

            if SESSION_LAST_ACTIVITY is None:
                continue

            elapsed = (
                time.time()
                - SESSION_LAST_ACTIVITY
            )

        # Destroy expired session.
        if elapsed >= SESSION_TTL_SECONDS:

            cleanup_session()


# ============================================================
# Start Background Watchdog
# ============================================================

threading.Thread(
    target=session_watchdog,
    daemon=True
).start()


# ============================================================
# Health Check
# ============================================================

@app.get("/health")
def health():

    return {
        "status": "ok",
        "service": "scanova-sandbox",
        "version": "2.1.0",
        "sandbox_image": IMAGE_NAME,
        "session_ttl_seconds": SESSION_TTL_SECONDS
    }


# ============================================================
# Create Sandbox Session
# ============================================================

@app.post("/sandbox/session")
def create_session(data: URLRequest):

    global ACTIVE_SESSION_ID
    global SESSION_LAST_ACTIVITY

    try:

        # ----------------------------------------------------
        # Validate URL
        # ----------------------------------------------------

        url = clean_url(
            str(data.url)
        )

        # ----------------------------------------------------
        # Generate unique session ID
        # ----------------------------------------------------

        session_id = str(
            uuid.uuid4()
        )

        # ----------------------------------------------------
        # Destroy any previous session
        #
        # This guarantees a clean container for the new user.
        # ----------------------------------------------------

        cleanup_session()

        # ----------------------------------------------------
        # Start fresh sandbox
        # ----------------------------------------------------

        docker_run(
            [
                "docker",
                "run",
                "-d",

                # Automatically remove container
                # when the main process exits.
                "--rm",

                "--name",
                CONTAINER_NAME,

                # noVNC
                "-p",
                f"{NOVNC_PORT}:6080",

                # VNC
                "-p",
                f"{VNC_PORT}:5900",

                # Drop all unnecessary Linux capabilities.
                "--cap-drop=ALL",

                # Prevent privilege escalation.
                "--security-opt",
                "no-new-privileges:true",

                # Limit process creation.
                "--pids-limit",
                "256",

                # Limit shared memory.
                "--shm-size",
                "256m",

                IMAGE_NAME
            ]
        )

        # ----------------------------------------------------
        # Give Xvfb / x11vnc / websockify time to start
        # ----------------------------------------------------

        time.sleep(3)

        # ----------------------------------------------------
        # Verify container
        # ----------------------------------------------------

        if not container_running():

            raise RuntimeError(
                "Sandbox container failed to start."
            )

        # ----------------------------------------------------
        # Open URL inside Chromium
        # ----------------------------------------------------

        docker_run(
            [
                "docker",
                "exec",

                "-e",
                "DISPLAY=:99",

                CONTAINER_NAME,

                "chromium",

                "--no-sandbox",

                "--disable-dev-shm-usage",

                "--disable-gpu",

                "--no-first-run",

                "--no-default-browser-check",

                # Disable media capture APIs.
                "--disable-features=MediaStream",

                # Do not allow camera/microphone prompts.
                "--deny-permission-prompts",

                # Prevent background persistence.
                "--disable-background-networking",

                "--disable-sync",

                "--disable-extensions",

                "--disable-component-update",

                "--new-window",

                url
            ]
        )

        # ----------------------------------------------------
        # Register active session
        # ----------------------------------------------------

        with SESSION_LOCK:

            ACTIVE_SESSION_ID = session_id

            SESSION_LAST_ACTIVITY = time.time()

        # ----------------------------------------------------
        # Return session information
        # ----------------------------------------------------

        return {
            "status": "created",

            "session_id": session_id,

            "url": url,

            "container": CONTAINER_NAME,

            "expires_in_seconds":
                SESSION_TTL_SECONDS,

            "viewer_url":
                (
                    f"http://localhost:"
                    f"{NOVNC_PORT}/vnc.html"
                    "?autoconnect=true"
                )
        }

    except ValueError as e:

        raise HTTPException(
            status_code=400,
            detail=str(e)
        )

    except Exception as e:

        # If anything fails during creation,
        # destroy the partially-created sandbox.
        cleanup_session()

        raise HTTPException(
            status_code=500,
            detail=str(e)
        )


# ============================================================
# Stop Sandbox Session
# ============================================================

@app.post("/sandbox/stop")
def stop_session(session_id: str):

    # --------------------------------------------------------
    # Verify session
    # --------------------------------------------------------

    with SESSION_LOCK:

        if ACTIVE_SESSION_ID is None:

            return {
                "status": "already_stopped"
            }

        if session_id != ACTIVE_SESSION_ID:

            raise HTTPException(
                status_code=403,
                detail="Invalid session ID."
            )

    # --------------------------------------------------------
    # Destroy sandbox
    # --------------------------------------------------------

    cleanup_session()

    return {
        "status": "stopped",
        "session_id": session_id
    }


# ============================================================
# Session Heartbeat
# ============================================================

@app.post("/sandbox/heartbeat")
def heartbeat(session_id: str):

    global SESSION_LAST_ACTIVITY

    with SESSION_LOCK:

        # ----------------------------------------------------
        # No active session
        # ----------------------------------------------------

        if ACTIVE_SESSION_ID is None:

            raise HTTPException(
                status_code=404,
                detail="No active session."
            )

        # ----------------------------------------------------
        # Invalid session
        # ----------------------------------------------------

        if session_id != ACTIVE_SESSION_ID:

            raise HTTPException(
                status_code=403,
                detail="Invalid session ID."
            )

        # ----------------------------------------------------
        # Refresh activity timestamp
        # ----------------------------------------------------

        SESSION_LAST_ACTIVITY = time.time()

    return {
        "status": "alive",
        "session_id": session_id,
        "expires_in_seconds":
            SESSION_TTL_SECONDS
    }


# ============================================================
# URL Analysis
# ============================================================

@app.post("/sandbox/analyze")
def analyze_url(data: URLRequest):

    try:

        # ----------------------------------------------------
        # Validate URL
        # ----------------------------------------------------

        url = clean_url(
            str(data.url)
        )

        start_time = time.time()

        # ----------------------------------------------------
        # Request URL
        # ----------------------------------------------------

        response = requests.get(
            url,
            timeout=15,
            allow_redirects=True,
            headers={
                "User-Agent":
                    "SCANOVA-Sandbox/2.1"
            }
        )

        # ----------------------------------------------------
        # Response time
        # ----------------------------------------------------

        response_time_ms = round(
            (time.time() - start_time) * 1000,
            2
        )

        # ----------------------------------------------------
        # Normalize headers
        # ----------------------------------------------------

        headers = {
            key.lower(): value
            for key, value
            in response.headers.items()
        }

        # ----------------------------------------------------
        # Security headers
        # ----------------------------------------------------

        security_headers = {

            "strict-transport-security":
                "HSTS",

            "content-security-policy":
                "CSP",

            "x-frame-options":
                "X-Frame-Options",

            "x-content-type-options":
                "X-Content-Type-Options",

            "referrer-policy":
                "Referrer-Policy",

            "permissions-policy":
                "Permissions-Policy"
        }

        # ----------------------------------------------------
        # Findings
        # ----------------------------------------------------

        findings = []

        for header, name in security_headers.items():

            if header not in headers:

                findings.append(
                    {
                        "header": name,
                        "status": "missing"
                    }
                )

        # ----------------------------------------------------
        # Analysis result
        # ----------------------------------------------------

        return {

            "status": "success",

            "url": url,

            "status_code":
                response.status_code,

            "final_url":
                response.url,

            "content_type":
                response.headers.get(
                    "content-type",
                    ""
                ),

            "response_time_ms":
                response_time_ms,

            "server":
                response.headers.get(
                    "server",
                    ""
                ),

            "redirects":
                len(response.history),

            "security_headers":
                {
                    name:
                        headers.get(header)
                    for header, name
                    in security_headers.items()
                },

            "findings":
                findings,

            "risk_indicators":
                len(findings)
        }

    except ValueError as e:

        raise HTTPException(
            status_code=400,
            detail=str(e)
        )

    except requests.RequestException as e:

        raise HTTPException(
            status_code=400,
            detail=(
                f"URL analysis failed: "
                f"{str(e)}"
            )
        )