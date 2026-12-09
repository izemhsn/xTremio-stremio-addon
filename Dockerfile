# Docker image for the xTremio addon.
#
# Build it:  docker build -t xtremio .
# Run it:    docker run -d --name xtremio -p 3000:3000 --env-file .env xtremio
#
# More in the "Option 2: Docker" section of README.md.

# Start from the official Node.js image ("alpine" = small Linux).
# Pinned to an exact version and digest, so every build uses the same base.
# To update: pick the new tag on Docker Hub, then replace both the tag and the
# sha256 digest (`docker buildx imagetools inspect node:<tag>` prints it).
FROM node:24.24.0-alpine3.25@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4

# Show this GitHub repo as the image's source on ghcr.io.
LABEL org.opencontainers.image.source=https://github.com/izemhsn/xTremio-stremio-addon

# The folder inside the container where the app lives.
WORKDIR /app

# Install dependencies first. Docker reuses this step until
# package.json or package-lock.json changes, so rebuilds are fast.
# --omit=dev skips tools that are only needed for tests, and the cache
# clean drops npm's download cache, which the image never uses again.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# Copy the app code.
COPY index.js ./
COPY src ./src

# In production mode the addon will not start without CONFIG_SECRET.
ENV NODE_ENV=production

# Don't run as root (the "node" user comes with the image).
USER node

# The addon listens on port 3000.
EXPOSE 3000

# Every 30 seconds Docker opens /health. If it fails 3 times in a row,
# `docker ps` shows the container as "unhealthy".
# The port follows PORT, so changing PORT in .env does not make a working
# container look unhealthy. It always checks 127.0.0.1, so if you set HOST,
# keep it to 0.0.0.0 (the default) or 127.0.0.1.
HEALTHCHECK CMD wget -q -O /dev/null "http://127.0.0.1:${PORT:-3000}/health" || exit 1

# Start the addon.
CMD ["node", "index.js"]
