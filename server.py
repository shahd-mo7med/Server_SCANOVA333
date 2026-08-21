from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl
 
import docker
import uuid
import requests
import time
import threading
import os
import socket
import ipaddress
 
from urllib.parse import urlparse, urljoin
 
 
# SCANOVA Sandbox API
 
app = FastAPI(
    title="SCANOVA Sandbox API",
    version="4.0.0"
)
 
 
# CORS
 
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
 
 
# Configuration
 
IMAGE_NAME = os.getenv(
    "SANDBOX_IMAGE",
    "scanova-sandbox-v3"
)
 
MAX_CONCURRENT_SESSIONS = int(
    os.getenv("MAX_CONCURRENT_SESSIONS", "5")
)
 
SESSION_IDLE_TIMEOUT = int(
    os.getenv("SESSION_IDLE_TIMEOUT", "900")
)
 
SESSION_MAX_LIFETIME = int(
    os.getenv("SESSION_MAX_LIFETIME", "3600")
)
 
CONTAINER_MEMORY_LIMIT = os.getenv(
    "CONTAINER_MEMORY_LIMIT", "1g"
)
 
CONTAINER_CPU_LIMIT = float(
    os.getenv("CONTAINER_CPU_LIMIT", "1.0")
)
 
CONTAINER_PIDS_LIMIT = int(
    os.getenv("CONTAINER_PIDS_LIMIT", "256")
)
 
CONTAINER_SHM_SIZE = os.getenv(
    "CONTAINER_SHM_SIZE", "256m"
)
 
NOVNC_CONTAINER_PORT = 6080
VNC_CONTAINER_PORT = 5900
 
MAX_ANALYZE_REDIRECTS = 10
 
# The docker network shared by the API container, the
# sandbox containers, and Traefik. Must be created as an
# external network before docker-compose up (see
# docker-compose.yml). Traefik discovers sandbox containers
# via labels on this network -- no host ports are published.
SANDBOX_NETWORK = os.getenv(
    "SANDBOX_NETWORK", "scanova-net"
)
 
# Public base URL of the reverse proxy, e.g.
# "https://sandbox.example.com". Used to build viewer_url.
PUBLIC_BASE_URL = os.getenv(
    "PUBLIC_BASE_URL", "http://127.0.0.1"
)
 
 
# Docker Client
# Talks to the Engine over the mounted /var/run/docker.sock.
 
docker_client = docker.from_env()
 
 
# Active Sessions
 
SESSIONS = {}
 
# Protects access to SESSIONS.
SESSION_LOCK = threading.Lock()
 
# Prevents multiple requests from creating containers
# simultaneously and bypassing the concurrency limit.
SESSION_CREATION_LOCK = threading.Lock()
 
 
# Request Models
 
class URLRequest(BaseModel):
    url: HttpUrl
 
 
# URL Cleaning / Validation
 
def clean_url(url: str) -> str:
 
    url = url.strip()
 
    # Handle accidental Markdown-style URLs:
    # [https://example.com](https://example.com)
 
    if (
        url.startswith("[")
        and "](" in url
        and url.endswith(")")
    ):
        try:
            url = url.split("](", 1)[1][:-1]
        except Exception:
            pass
 
    parsed = urlparse(url)
 
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are allowed.")
 
    if not parsed.netloc:
        raise ValueError("Invalid URL.")
 
    if parsed.username or parsed.password:
        raise ValueError(
            "URLs containing embedded credentials are not allowed."
        )
 
    return url
 
 
# SSRF Protection
 
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.amazonaws.com",
    "metadata.google.internal",
}
 
BLOCKED_IPS = {
    ipaddress.ip_address("169.254.169.254"),  # AWS EC2 metadata
    ipaddress.ip_address("169.254.169.253"),  # AWS DNS
    ipaddress.ip_address("100.100.100.200"),  # Alibaba metadata
}
 
 
def is_blocked_ip(ip):
 
    address = ipaddress.ip_address(ip)
 
    if address in BLOCKED_IPS:
        return True
 
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    ):
        return True
 
    return False
 
 
def validate_ssrf_target(url: str):
    """
    Validate the URL destination before making a server-side request.
    Only publicly routable IP addresses are allowed.
    """
 
    parsed = urlparse(url)
    hostname = parsed.hostname
 
    if not hostname:
        raise ValueError("Invalid URL hostname.")
 
    hostname = hostname.rstrip(".").lower()
 
    if hostname in BLOCKED_HOSTNAMES:
        raise ValueError(
            "Access to internal or metadata hosts is not allowed."
        )
 
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        ip = None
 
    if ip is not None:
        if is_blocked_ip(ip):
            raise ValueError(
                "Access to private or internal IP addresses is not allowed."
            )
        return
 
    try:
        resolved = socket.getaddrinfo(
            hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise ValueError("Unable to resolve the target hostname.")
 
    addresses = {result[4][0] for result in resolved}
 
    if not addresses:
        raise ValueError("Target hostname did not resolve to an IP address.")
 
    for ip in addresses:
        if is_blocked_ip(ip):
            raise ValueError(
                "Target hostname resolves to a private or "
                "internal IP address."
            )
 
 
# Container Helpers (docker-py)
 
def get_container(container_name):
    """Returns the container object, or None if it doesn't exist."""
    try:
        return docker_client.containers.get(container_name)
    except docker.errors.NotFound:
        return None
 
 
def container_running(container_name):
    container = get_container(container_name)
    if container is None:
        return False
    container.reload()
    return container.status == "running"
 
 
def traefik_labels(session_id: str):
    """
    Labels that let Traefik auto-discover this sandbox container
    on the shared docker network and route
    /session/{session_id}/* to its internal noVNC port (6080),
    stripping the prefix before forwarding. No host port
    publishing is needed.
    """
 
    router = f"scanova-{session_id}"
 
    return {
        "traefik.enable": "true",
 
        f"traefik.http.routers.{router}.rule":
            f"PathPrefix(`/session/{session_id}`)",
 
        f"traefik.http.routers.{router}.entrypoints": "web",
 
        f"traefik.http.services.{router}.loadbalancer.server.port":
            str(NOVNC_CONTAINER_PORT),
 
        f"traefik.http.middlewares.{router}-strip.stripprefix.prefixes":
            f"/session/{session_id}",
 
        f"traefik.http.routers.{router}.middlewares":
            f"{router}-strip",
    }
 
 
# Cleanup One Session
 
def cleanup_session(session_id):
 
    with SESSION_LOCK:
 
        session = SESSIONS.get(session_id)
 
        if session is None:
            return False
 
        container_name = session["container_name"]
 
        del SESSIONS[session_id]
 
    cleanup_container(container_name)
 
    return True
 
 
# Cleanup Container Directly
 
def cleanup_container(container_name):
    try:
        container = get_container(container_name)
        if container is not None:
            container.remove(force=True)
    except Exception as e:
        print(f"[CONTAINER CLEANUP ERROR] {container_name}: {e}")
 
 
# Session Watchdog
 
def session_watchdog():
 
    while True:
 
        time.sleep(10)
 
        now = time.time()
 
        with SESSION_LOCK:
            sessions_snapshot = list(SESSIONS.items())
 
        expired_sessions = []
 
        for session_id, session in sessions_snapshot:
 
            idle_time = now - session["last_activity"]
 
            if idle_time >= SESSION_IDLE_TIMEOUT:
                print(f"[WATCHDOG] Idle timeout: {session_id}")
                expired_sessions.append(session_id)
                continue
 
            lifetime = now - session["created_at"]
 
            if lifetime >= SESSION_MAX_LIFETIME:
                print(f"[WATCHDOG] Maximum lifetime: {session_id}")
                expired_sessions.append(session_id)
                continue
 
            if not container_running(session["container_name"]):
                print(f"[WATCHDOG] Container stopped: {session_id}")
                expired_sessions.append(session_id)
 
        for session_id in expired_sessions:
            cleanup_session(session_id)
 
 
threading.Thread(target=session_watchdog, daemon=True).start()
 
 
# Health Check
 
@app.get("/health")
def health():
 
    with SESSION_LOCK:
        active_sessions = len(SESSIONS)
 
    return {
        "status": "ok",
        "service": "scanova-sandbox",
        "version": "4.0.0",
        "sandbox_image": IMAGE_NAME,
        "active_sessions": active_sessions,
        "max_concurrent_sessions": MAX_CONCURRENT_SESSIONS,
        "session_idle_timeout": SESSION_IDLE_TIMEOUT,
        "session_max_lifetime": SESSION_MAX_LIFETIME,
        "container_memory_limit": CONTAINER_MEMORY_LIMIT,
        "container_cpu_limit": CONTAINER_CPU_LIMIT,
        "container_pids_limit": CONTAINER_PIDS_LIMIT,
        "container_shm_size": CONTAINER_SHM_SIZE,
    }
 
 
# Create Sandbox Session
 
@app.post("/sandbox/session")
def create_session(data: URLRequest):
 
    session_id = str(uuid.uuid4())
    container_name = f"scanova-session-{session_id}"
 
    with SESSION_CREATION_LOCK:
 
        try:
 
            url = clean_url(str(data.url))
            validate_ssrf_target(url)
 
            with SESSION_LOCK:
                if len(SESSIONS) >= MAX_CONCURRENT_SESSIONS:
                    raise HTTPException(
                        status_code=429,
                        detail="Maximum concurrent sandbox sessions reached.",
                    )
 
            # Start isolated container.
            # No -p ports published: Traefik reaches it over
            # SANDBOX_NETWORK using the labels below.
            docker_client.containers.run(
                IMAGE_NAME,
                name=container_name,
                detach=True,
                remove=True,
                network=SANDBOX_NETWORK,
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                pids_limit=CONTAINER_PIDS_LIMIT,
                mem_limit=CONTAINER_MEMORY_LIMIT,
                nano_cpus=int(CONTAINER_CPU_LIMIT * 1_000_000_000),
                shm_size=CONTAINER_SHM_SIZE,
                labels=traefik_labels(session_id),
            )
 
            # Give Xvfb / VNC / noVNC time to start.
            time.sleep(3)
 
            if not container_running(container_name):
                raise RuntimeError("Sandbox container failed to start.")
 
            container = get_container(container_name)
 
            # Open URL inside Chromium.
            container.exec_run(
                cmd=[
                    "chromium",
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-features=MediaStream",
                    "--deny-permission-prompts",
                    "--disable-background-networking",
                    "--disable-sync",
                    "--disable-extensions",
                    "--disable-component-update",
                    "--user-data-dir=/tmp/scanova-profile",
                    "--new-window",
                    url,
                ],
                environment={"DISPLAY": ":99"},
                detach=True,
            )
 
            now = time.time()
 
            session = {
                "session_id": session_id,
                "container_name": container_name,
                "url": url,
                "created_at": now,
                "last_activity": now,
            }
 
            with SESSION_LOCK:
                if len(SESSIONS) >= MAX_CONCURRENT_SESSIONS:
                    raise HTTPException(
                        status_code=429,
                        detail="Sandbox capacity became unavailable.",
                    )
                SESSIONS[session_id] = session
 
            # Public viewer URL, routed through the reverse proxy
            # by session_id -- no host port to know about.
            viewer_url = (
                f"{PUBLIC_BASE_URL}/session/{session_id}"
                f"/vnc.html?autoconnect=true"
            )
 
            return {
                "status": "created",
                "session_id": session_id,
                "url": url,
                "container": container_name,
                "expires_in_seconds": SESSION_IDLE_TIMEOUT,
                "max_lifetime_seconds": SESSION_MAX_LIFETIME,
                "viewer_url": viewer_url,
            }
 
        except HTTPException:
            cleanup_container(container_name)
            raise
 
        except ValueError as e:
            cleanup_container(container_name)
            raise HTTPException(status_code=400, detail=str(e))
 
        except Exception as e:
            cleanup_container(container_name)
            raise HTTPException(status_code=500, detail=str(e))
 
 
# Stop Sandbox Session
 
@app.post("/sandbox/stop")
def stop_session(session_id: str):
 
    with SESSION_LOCK:
        if session_id not in SESSIONS:
            return {"status": "already_stopped"}
 
    cleanup_session(session_id)
 
    return {"status": "stopped", "session_id": session_id}
 
 
# Session Heartbeat
 
@app.post("/sandbox/heartbeat")
def heartbeat(session_id: str):
 
    with SESSION_LOCK:
 
        session = SESSIONS.get(session_id)
 
        if session is None:
            raise HTTPException(status_code=404, detail="Session not found.")
 
        now = time.time()
        session["last_activity"] = now
 
        created_at = session["created_at"]
        lifetime = now - created_at
 
        remaining_lifetime = max(
            0, SESSION_MAX_LIFETIME - int(lifetime)
        )
 
    return {
        "status": "alive",
        "session_id": session_id,
        "idle_timeout": SESSION_IDLE_TIMEOUT,
        "max_lifetime_remaining": remaining_lifetime,
    }
 
 
# Get Session
 
@app.get("/sandbox/session/{session_id}")
def get_session(session_id: str):
 
    with SESSION_LOCK:
 
        session = SESSIONS.get(session_id)
 
        if session is None:
            raise HTTPException(status_code=404, detail="Session not found.")
 
        return {
            "status": "active",
            "session_id": session["session_id"],
            "container": session["container_name"],
            "created_at": session["created_at"],
            "last_activity": session["last_activity"],
        }
 
 
# URL Analysis
 
@app.post("/sandbox/analyze")
def analyze_url(data: URLRequest):
 
    try:
 
        current_url = clean_url(str(data.url))
        validate_ssrf_target(current_url)
 
        start_time = time.time()
 
        session = requests.Session()
        session.trust_env = False
        session.headers.update({"User-Agent": "SCANOVA-Sandbox/4.0"})
 
        response = None
        redirect_count = 0
 
        while True:
 
            validate_ssrf_target(current_url)
 
            response = session.get(
                current_url, timeout=15, allow_redirects=False
            )
 
            if response.status_code not in (301, 302, 303, 307, 308):
                break
 
            redirect_count += 1
 
            if redirect_count > MAX_ANALYZE_REDIRECTS:
                raise ValueError("Maximum redirect limit exceeded.")
 
            location = response.headers.get("location")
 
            if not location:
                break
 
            next_url = urljoin(current_url, location)
            next_url = clean_url(next_url)
            validate_ssrf_target(next_url)
 
            current_url = next_url
 
        response_time_ms = round((time.time() - start_time) * 1000, 2)
 
        headers = {
            key.lower(): value for key, value in response.headers.items()
        }
 
        security_headers = {
            "strict-transport-security": "HSTS",
            "content-security-policy": "CSP",
            "x-frame-options": "X-Frame-Options",
            "x-content-type-options": "X-Content-Type-Options",
            "referrer-policy": "Referrer-Policy",
            "permissions-policy": "Permissions-Policy",
        }
 
        findings = []
 
        for header, name in security_headers.items():
            if header not in headers:
                findings.append({"header": name, "status": "missing"})
 
        return {
            "status": "success",
            "url": str(data.url),
            "status_code": response.status_code,
            "final_url": current_url,
            "content_type": response.headers.get("content-type", ""),
            "response_time_ms": response_time_ms,
            "server": response.headers.get("server", ""),
            "redirects": redirect_count,
            "security_headers": {
                name: headers.get(header)
                for header, name in security_headers.items()
            },
            "findings": findings,
            "risk_indicators": len(findings),
        }
 
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
 
    except requests.RequestException as e:
        raise HTTPException(
            status_code=400, detail=f"URL analysis failed: {str(e)}"
        )