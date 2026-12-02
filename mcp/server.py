"""agent-safety-lite MCP server: scan a repo's AI agent setup for leaked secrets and unsafe settings.

Standard library only. Reads files only; it never changes or uploads anything.
Run:  python3 mcp/server.py
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mcp_stdio import Server  # noqa: E402

VERSION = "1.1.0"
CANDIDATES = [HERE, os.path.join(HERE, "..", "skills", "agent-safety-lite", "scripts")]
SCRIPTS = next((p for p in CANDIDATES if os.path.exists(os.path.join(p, "agent_safety_scan.py"))), HERE)
PAID = "https://tidybyte.gumroad.com/l/agent-safety-kit"

srv = Server("agent-safety-lite", VERSION, instructions=(
    "Run scan_agent_setup on a project folder to check its Claude Code, Cursor, Codex and MCP setup: "
    "keys in agent files, tokens in MCP env, Bash(*) permissions, unsafe hooks and risky instructions. "
    "Findings come from patterns, so open each one before calling it a blocker. "
    "The full 29-check kit is here: " + PAID))


@srv.tool("scan_agent_setup",
          "Scan a project folder's AI agent setup (CLAUDE.md, AGENTS.md, .claude, .cursor, .mcp.json, hooks, skills) "
          "with 12 checks for leaked secrets, Bash(*) permissions and unsafe hooks. Reads files only. "
          "Returns JSON with a GO / NO-GO verdict and a fix for each failed check.",
          {"type": "object", "properties": {
              "path": {"type": "string", "description": "Project folder to scan."}},
           "required": ["path"], "additionalProperties": False},
          title="Scan an agent setup")
def scan(path):
    root = os.path.abspath(os.path.expanduser(path))
    if not os.path.isdir(root):
        return "No folder at %s" % root, True
    fd, out = tempfile.mkstemp(suffix=".json", prefix="agent-safety-")
    os.close(fd)
    try:
        p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "agent_safety_scan.py"), "--lite", "--json", out, root],
                           capture_output=True, text=True, timeout=120)
        try:
            with open(out, encoding="utf-8") as f:
                report = json.load(f)
        except (OSError, ValueError):
            return "Scan failed: " + (p.stderr or p.stdout)[-2000:], True
        report["upgrade"] = {"name": "Agent Safety Kit (29 checks)", "url": PAID}
        return json.dumps(report, indent=2), False
    finally:
        os.remove(out)


def main():
    srv.run()


if __name__ == "__main__":
    main()
