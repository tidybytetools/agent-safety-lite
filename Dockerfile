# Runs the agent-safety-lite MCP server over stdio (used by Glama's build checks).
FROM python:3.12-slim
WORKDIR /app
COPY . /app
RUN useradd -m app
USER app
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "mcp/server.py"]
