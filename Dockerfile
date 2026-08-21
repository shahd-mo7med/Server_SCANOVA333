FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
ENV DISPLAY=:99

# Install Chromium + Sandbox Environment

RUN apt-get update && apt-get install -y \
    chromium \
    chromium-sandbox \
    xvfb \
    x11vnc \
    novnc \
    websockify \
    ca-certificates \
    fonts-liberation \
    fonts-noto-color-emoji \
    && rm -rf /var/lib/apt/lists/*

# Chromium Enterprise Security Policies

RUN mkdir -p /etc/chromium/policies/managed && \
    printf '%s\n' '{' \
    '  "AudioCaptureAllowed": false,' \
    '  "VideoCaptureAllowed": false,' \
    '  "ScreenCaptureAllowed": false' \
    '}' > /etc/chromium/policies/managed/scanova-security.json && \
    chmod 644 /etc/chromium/policies/managed/scanova-security.json

# Create non-root sandbox user

RUN useradd \
    --create-home \
    --shell /bin/bash \
    sandbox

USER sandbox

WORKDIR /home/sandbox

# Runtime Directories

RUN mkdir -p \
    /home/sandbox/.config/chromium \
    /home/sandbox/.cache/chromium \
    /tmp/scanova-profile

# Container Runtime
# Each sandbox container owns:
#   Xvfb      :99
#   VNC       :5900
#   noVNC     :6080
#   Chromium
# The API publishes 5900/6080 dynamically per container.

CMD ["bash", "-c", "\
Xvfb :99 -screen 0 1280x720x24 -ac & \
sleep 2 && \
x11vnc \
    -display :99 \
    -forever \
    -shared \
    -nopw \
    -rfbport 5900 & \
sleep 2 && \
websockify \
    --web=/usr/share/novnc \
    6080 \
    localhost:5900 & \
sleep 2 && \
exec chromium \
    --no-sandbox \
    --disable-dev-shm-usage \
    --disable-gpu \
    --no-first-run \
    --no-default-browser-check \
    --disable-background-networking \
    --disable-sync \
    --disable-extensions \
    --disable-component-update \
    --disable-features=MediaStream \
    --deny-permission-prompts \
    --user-data-dir=/tmp/scanova-profile \
    about:blank \
"]
