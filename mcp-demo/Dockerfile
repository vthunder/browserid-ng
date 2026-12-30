# browserid-ng MCP-auth demo — build from the REPO ROOT (like guestbook-mcp):
#   docker build -f mcp-demo/Dockerfile -t mcp-demo .
# It bundles the local @browserid-ng/mcp-auth package (a file: dependency), so
# the build context must include sdk/mcp-auth.
# Base image pinned by digest (audit 2026-11 W7-7): the tag names the
# version a human chose, the digest makes the build reproducible. Bump by
# re-resolving the tag (multi-arch manifest list, 2026-11-03).
FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202

WORKDIR /app

# The local file: dependency must be present before `npm ci` resolves it.
COPY sdk/mcp-auth ./sdk/mcp-auth

WORKDIR /app/mcp-demo
COPY mcp-demo/package.json mcp-demo/package-lock.json ./
RUN npm ci --omit=dev

COPY mcp-demo/src src

ENV NODE_ENV=production PORT=3300
EXPOSE 3300

CMD ["node", "src/server.mjs"]
