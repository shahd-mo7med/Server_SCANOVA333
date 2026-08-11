FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    chromium \
    chromium-sandbox \
    xvfb \
    x11vnc \
    ca-certificates \
    fonts-liberation \
    fonts-noto-color-emoji \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash sandbox

USER sandbox

WORKDIR /home/sandbox

CMD ["bash", "-c", "Xvfb :99 -screen 0 1280x720x24 & sleep 2 && x11vnc -display :99 -forever -shared -nopw -rfbport 5900 & export DISPLAY=:99 && chromium --no-sandbox --disable-dev-shm-usage"]