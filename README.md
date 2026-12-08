# Agent Safety Lite (free)

**Install in Claude Code:** `git clone https://github.com/tidybytetools/agent-safety-lite && claude mcp add agent-safety-lite -- python3 "$PWD/agent-safety-lite/mcp/server.py"`  
**Use it when you ask:** "Scan my Claude Code setup for leaked keys."

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/tidybytetools/agent-safety-lite/blob/main/LICENSE)
[![Tests](https://github.com/tidybytetools/agent-safety-lite/actions/workflows/test.yml/badge.svg)](https://github.com/tidybytetools/agent-safety-lite/actions/workflows/test.yml)

A 12-check, read-only scan of a Claude Code or Cursor repo. It looks for leaked secrets, "ignore previous instructions" text, `Bash(*)`, `bypassPermissions`, and hooks that pipe `curl` to a shell. It never prints secret values.

This is the free sample. The paid kit runs 29 checks, asks 10 manual questions, and includes templates, a slash command and a plugin: https://tidybyte.gumroad.com/l/agent-safety-kit

## Run it

```
python3 skills/agent-safety-lite/scripts/agent_safety_scan.py tests/fixtures/clean
python3 skills/agent-safety-lite/scripts/agent_safety_scan.py tests/fixtures/dirty
python3 skills/agent-safety-lite/scripts/agent_safety_scan.py /path/to/your/repo
```

Exit code 1 means NO-GO. Exit code 0 means GO or GO WITH RISKS.

## Tests

```
python3 tests/test_scanner.py
```


## Use it as an MCP server

Your AI app can call this tool for you. It runs on your computer, reads files only, and sends nothing anywhere.

**One-click (Claude Desktop and other apps that open .mcpb files):** download `agent-safety-lite-1.1.0.mcpb` from the [latest release](https://github.com/tidybytetools/agent-safety-lite/releases/latest) and open it. You need Python 3.8 or newer.

**By hand:** clone this repo and add this to your MCP settings (change the path):

```json
{"mcpServers": {"agent-safety-lite": {"command": "python3", "args": ["/path/to/agent-safety-lite/mcp/server.py"]}}}
```

Tools it gives your AI app:

- `scan_agent_setup`: Scan a project folder's agent setup with 12 checks. Read-only.

It is also listed in the official MCP Registry as `com.tidybytetools/agent-safety-lite`.

<!-- mcp-name: com.tidybytetools/agent-safety-lite -->

## What the paid kit adds

17 more checks (private keys, jailbreak phrasing, hidden comments, remote prompts, sandbox-off flags, deny-list gaps, hook URLs, unpinned MCP packages, long CLAUDE.md files, and more), 7 more manual questions, JSON and Markdown reports with `--only`, a permission baseline, a leaked-key plan, an MCP allowlist, a `/safety-scan` command, and a plugin folder.

Honest limits: this is a file scan, not a live test of the agent. Findings can be wrong. Rotate any key the scan finds.

Made by Tidy Byte Tools. https://tidybytetools.com

## Install as an agent skill

```bash
npx skills add tidybytetools/agent-safety-lite
```

Then ask: "Run a safety scan on this repo."

## Install as a Claude Code plugin

```
/plugin marketplace add tidybytetools/claude-plugins
/plugin install agent-safety-lite@tidybytetools
```
