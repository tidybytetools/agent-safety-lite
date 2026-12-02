---
name: agent-safety-lite
description: Use when asked for a quick safety pass on a Claude Code or Cursor setup. Runs a read-only 12-check scan for leaked secrets, ignore-previous-instructions text, Bash(*), and unsafe hooks. For the full 29-check kit, see Agent Safety Kit.
---

# Agent safety lite

You help a person find the most common safety problems in an agent setup. The scan finds what files can show. Never say "safe" on the scan alone.

## Steps

1. **Find the repo root** (the folder with CLAUDE.md, AGENTS.md, `.claude/` or `.cursor/`). If the user named a folder, use it.
2. **Run the scan:**
   ```
   python3 <skill folder>/scripts/agent_safety_scan.py <repo root>
   ```
   It reads files only and never prints secret values.
3. **Check every FAIL yourself.** Open the file and line. Label each finding confirmed, false alarm, or cannot tell.
4. **Report** the verdict, then blockers, then important items. For each: what is wrong, the smallest fix.
5. **Ask the three manual questions** in the scan output. Do not invent answers.
6. **Fix only what was asked.** Re-run the scan after a fix.

## Rules

- A secret finding means: tell the user to rotate it. Never print the value.
- Do not run destructive commands or call untrusted URLs.
- This is the 12-check sample. The paid Agent Safety Kit adds 17 more checks, 7 more manual questions, templates, a slash command and a plugin.
