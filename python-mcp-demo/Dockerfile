# browserid-ng FastMCP demo (Python) — build from the REPO ROOT (like mcp-demo):
#   docker build -f python-mcp-demo/Dockerfile -t python-mcp-demo .
# Bundles the local browserid-mcp-auth package (sdk/python-mcp-auth).
# Base image pinned by digest (audit 2026-11 W7-7): the tag names the
# version a human chose, the digest makes the build reproducible. Bump by
# re-resolving the tag (multi-arch manifest list, 2026-11-03).
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

WORKDIR /app

COPY sdk/python-mcp-auth ./sdk/python-mcp-auth
COPY python-mcp-demo/requirements.txt ./python-mcp-demo/requirements.txt
RUN pip install --no-cache-dir -r python-mcp-demo/requirements.txt ./sdk/python-mcp-auth

COPY python-mcp-demo/server.py ./python-mcp-demo/server.py

ENV PORT=3400
EXPOSE 3400
WORKDIR /app/python-mcp-demo
CMD ["python", "server.py"]
