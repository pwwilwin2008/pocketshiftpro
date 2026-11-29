# PocketShift — Production Main Backend & Multi-Portal Web Server (Port 3000)
FROM node:22-alpine

WORKDIR /app

# Install production & build dependencies
COPY package.json ./
RUN npm install --no-audit --no-fund

# Copy application source & static portals
COPY . .

# Rebuild browser Firebase bundle and verify TypeScript cleanly
RUN npm run build:bundle && npm run build

# Ensure persistent data directory exists and is owned by non-root user
RUN mkdir -p /app/data && chown -R node:node /app

USER node

ENV NODE_ENV=production
ENV PORT=3000
ENV DATA_DIR=/app/data

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT}/api/health >/dev/null || exit 1

CMD ["node", "server.ts"]
