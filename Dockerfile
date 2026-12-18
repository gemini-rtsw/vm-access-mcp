# vm-access-mcp: MCP server that runs read-only commands (ls, cat, tail) on
# VMs over SSH. The SSH credentials are mounted read-only at /config from the
# deployment directory; they are never in the image.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONWARNINGS=ignore::DeprecationWarning \
    VM_MCP_CONFIG=/config/config.toml \
    USER=vm-access-mcp
# USER: asyncssh needs a local user name, and the container runs as a uid
# with no passwd entry.

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ .

# The unit and compose file run it --read-only as the owner of /config.
USER nobody
EXPOSE 8002
CMD ["python", "server.py", "--http"]
