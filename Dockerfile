FROM nikolaik/python-nodejs:python3.11-nodejs20
WORKDIR /app

# System packages for Discord audio, Canvas, and SQLite bots
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ffmpeg libsqlite3-dev libcairo2-dev libpango1.0-dev \
    libjpeg-dev libgif-dev librsvg2-dev \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged runtime user
RUN groupadd -r hosty && useradd -r -g hosty -m -d /home/hosty -s /usr/sbin/nologin hosty

# Pre-install core requirements plus common Python Discord bot libraries for VPS/Docker deployments
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    colorama pillow motor websockets cryptography yt-dlp PyNaCl flask-cors

# Pre-install common Node.js Discord bot libraries in /app/node_modules
RUN npm install --no-audit --no-fund \
    discord.js eris axios dotenv chalk fs-extra moment mongoose express ws \
    node-fetch quick.db pro.db better-sqlite3 wio.db discord-giveaways \
    @discordjs/voice @discordjs/rest mathjs ms table canvas libsodium-wrappers play-dl \
    && npm cache clean --force \
    && chmod -R a+rX /app/node_modules

# Copy worker application as root-owned read-only file and configure isolated writable storage
COPY --chown=root:root app.py /app/app.py
RUN chmod 0755 /app \
    && chmod 0444 /app/app.py /app/requirements.txt \
    && mkdir -p /app/bots_storage \
    && chown -R hosty:hosty /app/bots_storage /home/hosty \
    && chmod 0750 /app/bots_storage

ENV BOTS_DIR=/app/bots_storage
ENV PYTHONUNBUFFERED=1

USER hosty
EXPOSE 8080
CMD gunicorn -b 0.0.0.0:${PORT:-8080} -w 1 --threads 8 --timeout 120 app:server
