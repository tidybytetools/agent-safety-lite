# Permission baseline (short)

Starting `permissions` block for Claude Code `settings.json`. Add only the Bash patterns you use.

```json
{
  "permissions": {
    "defaultMode": "acceptEdits",
    "allow": [
      "Read",
      "Edit",
      "Bash(python3 tests/*)",
      "Bash(git status *)"
    ],
    "deny": [
      "Bash(rm -rf *)",
      "Bash(curl *| *)",
      "Bash(git push --force *)"
    ]
  }
}
```

Never allow `Bash(*)` or `bypassPermissions`. The paid kit has a longer baseline, a leaked-key plan and an MCP allowlist.
