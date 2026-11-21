FROM nikolaik/python-nodejs:python3.11-nodejs20
WORKDIR /app

# System packages for Discord audio, Canvas, and SQLite bots
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ffmpeg libsqlite3-dev libcairo2-dev libpango1.0-dev \
    libjpeg-dev libgif-dev librsvg2-dev \
    && rm -rf /var/lib/apt/lists/*

# Pre-install common Python Discord bot libraries so bots start in ~2 seconds
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    discord.py aiohttp colorama python-dotenv pillow pymongo motor \
    beautifulsoup4 websockets cryptography pytz yt-dlp PyNaCl flask-cors

# Pre-install common Node.js Discord bot libraries globally
RUN npm install --no-audit --no-fund \
    discord.js eris axios dotenv chalk fs-extra moment mongoose express ws \
    node-fetch quick.db pro.db better-sqlite3 wio.db discord-giveaways \
    @discordjs/voice @discordjs/rest mathjs ms table canvas libsodium-wrappers play-dl \
    && npm cache clean --force

COPY app.py .
RUN mkdir -p bots_storage
EXPOSE 8080
CMD gunicorn -b 0.0.0.0:${PORT:-8080} -w 1 --threads 8 --timeout 120 app:app
