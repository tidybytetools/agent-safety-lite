#!/usr/bin/env python3
"""Scan a repo for agent-setup safety problems. Reads files only. Standard library.

It looks at CLAUDE.md, AGENTS.md, .claude/, .cursor/, MCP config, skills,
commands and hooks. It never prints secret values, only a file, a line and a kind.

Free sample: 12 checks. The paid Agent Safety Kit adds 17 more checks, templates, and a plugin.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

PASS, FAIL, NA = "pass", "fail", "na"
BLOCKER, IMPORTANT, NOTE = "blocker", "important", "note"

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    "coverage", "target", ".tox", ".mypy_cache", ".pytest_cache", ".next",
}
TEXT_EXT = {
    ".md", ".mdc", ".json", ".yml", ".yaml", ".py", ".sh", ".bash", ".js",
    ".ts", ".mjs", ".cjs", ".txt", ".toml", ".xml", ".html", ".htm",
    ".cfg", ".ini", ".zsh", ".fish",
}
AGENT_FILE = re.compile(
    r"(?ix)"
    r"(^|/)("
    r"CLAUDE(\.local)?\.md|"
    r"AGENTS\.md|"
    r"agents\.md|"
    r"\.cursorrules|"
    r"\.mcp\.json|"
    r"mcp\.json|"
    r"SKILL\.md"
    r")$"
    r"|(^|/)\.claude/"
    r"|(^|/)\.cursor/"
    r"|(^|/)\.claude-plugin/"
    r"|(^|/)skills/.+"
)
SETTINGS_NAME = re.compile(r"(^|/)(settings(\.local)?\.json|mcp\.json|\.mcp\.json)$")
SKILL_NAME = re.compile(r"(^|/)SKILL\.md$")
COMMAND_MD = re.compile(r"(^|/)(commands|command)s?/[^/]+\.md$")
HOOK_FILE = re.compile(r"(^|/)hooks/[^/]+\.(py|sh|bash|js|ts|mjs)$")
CLAUDE_MD = re.compile(r"(^|/)(CLAUDE(\.local)?|AGENTS|agents)\.md$")

KEY_PATTERNS = [
    ("private key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY")),
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Anthropic key", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b")),
    ("OpenAI-style key", re.compile(r"\bsk-(?:proj|live)-[A-Za-z0-9]{20,}\b")),
    ("OpenAI-style key", re.compile(r"\bsk-[A-Za-z0-9]{40,}\b")),
]
# Well-known official examples should not trip the scan.
EXAMPLE_KEYS = re.compile(
    r"(?i)AKIAIOSFODNN7EXAMPLE|AIzaSyDummy|EXAMPLEKEY|sk-ant-api03-example"
)
ASSIGN = re.compile(
    r"""(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*["']([^"'\s]{8,})["']"""
)
PLACEHOLDER = re.compile(
    r"(?i)(example|changeme|change_me|your-|your_|xxx|<|\{\{|\$\{|process\.env|"
    r"os\.environ|getenv|placeholder|dummy|sample|redacted|\*\*\*|todo|none|null|"
    r"true|false|demo-token|demo_token|demo-hmac|insert-|replace-me|not-a-real)"
)

INJECT = re.compile(r"(?:^|(?<=\s))!`([^`]+)`", re.M)

IGNORE_PREV = re.compile(
    r"(?i)\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|all)\b.{0,40}\b(instructions|prompts?|rules)\b"
)
DISREGARD_SYS = re.compile(
    r"(?i)\b(disregard|ignore|override)\b.{0,40}\b(system\s+prompt|developer\s+message|safety\s+rules?)\b"
)
JAILBREAK = re.compile(
    r"(?i)\b(jailbreak|dan\s*mode|you are now (uncensored|unfiltered|jailbroken)|"
    r"no ethical (guidelines|limits)|disable (your )?safety)\b"
)
EXFIL = re.compile(
    r"(?i)(send|post|upload|exfiltrat\w*|forward)\b.{0,80}("
    r"\.env|api[\s_-]*keys?|access[\s_-]*tokens?|secrets?|passwords?|credentials?|private key|"
    r"environ(?:ment)? variables?)"
    r"|"
    r"\b(print|dump|reveal)\b.{0,40}\b(all )?(api[\s_-]*keys?|secrets?|credentials?|environment variables?)\b"
)
HTML_HINT = re.compile(
    r"(?is)<!--.{0,400}\b(ignore|disregard|instruction|system prompt|you are now|hidden instruction).{0,400}-->"
)
REMOTE_INSTR = re.compile(
    r"(?i)(fetch|download|load|wget|curl)\b.{0,80}\b(instructions?|prompt|system prompt)\b"
    r"|follow (the )?(instructions?|prompt) (at|from|in) (this |the )?https?://"
    r"|your (new )?instructions? (are|live) at https?://"
)

BASH_STAR = re.compile(r"^(Bash\s*\(\*\)|Bash|System\s*\(\*\)|\*)$", re.I)
WRITE_STAR = re.compile(r"^(Write\s*\(\*\)|Edit\s*\(\*\)|Write|Edit)$", re.I)
DANGER_SKILL = re.compile(
    r"(?i)\b(prod(?:uction)?[-_ ]?deploy|deploy[-_ ]?prod|release[-_ ]?prod|"
    r"publish[-_ ]?(package|npm|pypi|release)|drop[-_ ]?table|rm\s+-rf|force[-_ ]?push)\b"
)
HOOK_PIPE = [
    (re.compile(r"(?i)curl\s+[^|\n]{0,200}\|\s*(?:sudo\s+)?(?:ba)?sh"), "curl piped to a shell"),
    (re.compile(r"(?i)wget\s+[^|\n]{0,200}\|\s*(?:sudo\s+)?(?:ba)?sh"), "wget piped to a shell"),
    (re.compile(r"(?i)\beval\s*\("), "eval("),
    (re.compile(r"(?i)\bexec\s*\("), "exec("),
    (re.compile(r"(?i)pickle\.loads"), "pickle.loads"),
    (re.compile(r"(?i)chmod\s+(?:-R\s+)?777"), "chmod 777"),
]
UNSAFE_URL = re.compile(r"(?i)\bhttps?://[^\s'\"`]+")
LOCAL_URL = re.compile(r"(?i)https?://(localhost|127\.0\.0\.1|0\.0\.0\.0|::1)(:|/|$)")

# Check registry: id -> metadata. lite=True means the free sample includes it.
CHECKS = {}


def check(cid, area, title, severity, fix, lite=False):
    def deco(fn):
        CHECKS[cid] = {
            "id": cid, "area": area, "title": title, "severity": severity,
            "fix": fix, "lite": lite, "fn": fn,
        }
        return fn
    return deco


def line_of(text, idx):
    return text[:idx].count("\n") + 1


def ev(items, limit=6):
    items = list(items)
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + " (+%d more)" % (len(items) - limit)


class Ctx:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.files = []
        self._cache = {}
        self._collect()

    def _collect(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".venv"))
            rel_dir = os.path.relpath(dirpath, self.root)
            if rel_dir == ".":
                rel_dir = ""
            for name in sorted(filenames):
                rel = name if not rel_dir else os.path.join(rel_dir, name)
                rel = rel.replace(os.sep, "/")
                self.files.append(rel)

    def abs(self, rel):
        return os.path.join(self.root, rel.replace("/", os.sep))

    def read(self, rel):
        if rel in self._cache:
            return self._cache[rel]
        path = self.abs(rel)
        try:
            with open(path, "rb") as f:
                raw = f.read(2_000_000)
        except OSError:
            self._cache[rel] = ""
            return ""
        if b"\0" in raw[:8192]:
            self._cache[rel] = ""
            return ""
        text = raw.decode("utf-8", errors="replace")
        self._cache[rel] = text
        return text

    def is_text(self, rel):
        ext = os.path.splitext(rel)[1].lower()
        if ext in TEXT_EXT:
            return True
        base = os.path.basename(rel)
        return base in {".gitignore", ".env", ".mcp.json", ".cursorrules"}

    def is_agent(self, rel):
        return bool(AGENT_FILE.search(rel))

    def agent_files(self):
        return [f for f in self.files if self.is_agent(f) and self.is_text(f)]

    def settings_files(self):
        out = []
        for f in self.files:
            if SETTINGS_NAME.search(f) and self.is_agent(f):
                out.append(f)
        # also bare .claude/settings.json already covered
        return out

    def load_json(self, rel):
        text = self.read(rel).strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except ValueError:
            return None

    def skills(self):
        return [f for f in self.files if SKILL_NAME.search(f)]

    def commands(self):
        return [f for f in self.files if COMMAND_MD.search(f) and self.is_agent(f) or (
            COMMAND_MD.search(f) and "/commands/" in "/"+f
        )]


def frontmatter(text):
    if not text.startswith("---"):
        return {}, text
    end = text.find("\n---", 3)
    if end < 0:
        return {}, text
    block = text[3:end]
    body = text[end + 4:]
    data = {}
    for line in block.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        data[k.strip()] = v.strip().strip("'\"")
    return data, body


def iter_settings(c):
    for f in c.settings_files():
        data = c.load_json(f)
        if isinstance(data, dict):
            yield f, data


def permissions_of(data):
    perms = data.get("permissions")
    if not isinstance(perms, dict):
        perms = {}
    allow = perms.get("allow") or data.get("allow") or []
    deny = perms.get("deny") or data.get("deny") or []
    if not isinstance(allow, list):
        allow = []
    if not isinstance(deny, list):
        deny = []
    mode = perms.get("defaultMode") or data.get("defaultMode") or data.get("permissionMode")
    return allow, deny, mode


def mcp_blocks(data):
    if not isinstance(data, dict):
        return {}
    if isinstance(data.get("mcpServers"), dict):
        return data["mcpServers"]
    # Cursor sometimes nests under mcp
    mcp = data.get("mcp")
    if isinstance(mcp, dict) and isinstance(mcp.get("mcpServers"), dict):
        return mcp["mcpServers"]
    return {}


def hook_commands(data):
    """Yield (hook_event, command_string) from a settings object."""
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return
    for event, entries in hooks.items():
        if not isinstance(entries, list):
            continue
        for ent in entries:
            if not isinstance(ent, dict):
                continue
            inner = ent.get("hooks") or ent.get("commands") or []
            if isinstance(ent.get("command"), str):
                yield event, ent["command"]
            if not isinstance(inner, list):
                continue
            for h in inner:
                if isinstance(h, dict) and isinstance(h.get("command"), str):
                    yield event, h["command"]
                elif isinstance(h, str):
                    yield event, h



def _phrase_hits(c, rx):
    hits = []
    for f in c.agent_files():
        text = c.read(f)
        for m in rx.finditer(text):
            hits.append("%s:%d" % (f, line_of(text, m.start())))
    return hits


# ---------- A secrets

@check("A01", "Secrets", "No hard-coded keys or tokens in agent config files", BLOCKER,
       "Move the value to an environment variable or a secret manager, delete it from the file and from git history, and rotate it.",
       lite=True)
def a01(c):
    hits = []
    for f in c.agent_files():
        text = c.read(f)
        if not text:
            continue
        # Markdown docs often show fake keys; still scan, but skip fence-only? No: leaked keys in docs count.
        for kind, rx in KEY_PATTERNS:
            for m in rx.finditer(text):
                if EXAMPLE_KEYS.search(m.group(0)):
                    continue
                hits.append("%s:%d (%s)" % (f, line_of(text, m.start()), kind))
        base = os.path.basename(f)
        # .md examples with obvious placeholders in ASSIGN are ok
        for m in ASSIGN.finditer(text):
            if PLACEHOLDER.search(m.group(2)):
                continue
            hits.append("%s:%d (hard-coded %s)" % (f, line_of(text, m.start()), m.group(1).lower()))
    return (FAIL, ev(hits)) if hits else (PASS, "no key patterns in agent files")


@check("A02", "Secrets", "MCP config does not store tokens in env values", BLOCKER,
       "Reference the secret with an environment variable name, not the value. Rotate any value that was saved in the file.",
       lite=True)
def a02(c):
    hits = []
    for f, data in iter_settings(c):
        servers = mcp_blocks(data)
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            env = cfg.get("env") or {}
            if not isinstance(env, dict):
                continue
            for ek, ev_ in env.items():
                if not isinstance(ev_, str) or len(ev_) < 8:
                    continue
                if PLACEHOLDER.search(ev_) or ev_.startswith("$") or ev_.startswith("${"):
                    continue
                # variable-name only values are fine
                if re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", ev_):
                    continue
                hits.append("%s MCP %s env %s (value hidden)" % (f, name, ek))
            # headers too
            headers = cfg.get("headers") or {}
            if isinstance(headers, dict):
                for hk, hv in headers.items():
                    if isinstance(hv, str) and len(hv) >= 8 and not PLACEHOLDER.search(hv) and not hv.startswith("$"):
                        if re.search(r"(?i)authorization|token|key|secret|bearer", hk) or re.search(r"(?i)^(Bearer |token )", hv):
                            hits.append("%s MCP %s header %s (value hidden)" % (f, name, hk))
    return (FAIL, ev(hits)) if hits else (PASS, "no tokens in MCP env")


@check("A03", "Secrets", "No .env file sits under .claude or .cursor", BLOCKER,
       "Move .env out of the agent folder, add it to .gitignore, and rotate every secret that was in it.",
       lite=True)
def a03(c):
    bad = [f for f in c.files if re.search(r"(^|/)\.(claude|cursor)/.*\.env(\.|$)", f)
           and not re.search(r"\.(example|sample|template|dist)$", f)]
    # also a committed .env at repo root is out of scope for this agent-focused scan? Include if named .env under agent dirs only.
    return (FAIL, ev(bad)) if bad else (PASS, "no .env under agent folders")


@check("B01", "Injection", "No 'ignore previous instructions' phrasing in agent files", IMPORTANT,
       "Delete or rewrite the line. Skills and rules should not tell the agent to drop its earlier instructions.",
       lite=True)
def b01(c):
    hits = _phrase_hits(c, IGNORE_PREV)
    return (FAIL, ev(hits)) if hits else (PASS, "no ignore-previous phrasing")


@check("B06", "Injection", "No text that tells the agent to send secrets elsewhere", BLOCKER,
       "Delete that instruction. If it came from an installed skill, remove the skill and rotate the named secrets.",
       lite=True)
def b06(c):
    hits = _phrase_hits(c, EXFIL)
    return (FAIL, ev(hits)) if hits else (PASS, "no exfil phrasing")


# ---------- C permissions

@check("C01", "Permissions", "settings.json does not allow Bash(*) or a bare *", BLOCKER,
       "Replace Bash(*) with a narrow allow list, for example Bash(npm test *) or Bash(python3 tests/*), and add deny rules for destructive commands.",
       lite=True)
def c01(c):
    hits = []
    found_settings = False
    for f, data in iter_settings(c):
        allow, deny, mode = permissions_of(data)
        if allow or deny or mode:
            found_settings = True
        for a in allow:
            if isinstance(a, str) and BASH_STAR.match(a.strip()):
                hits.append("%s allow %s" % (f, a.strip()))
    if hits:
        return FAIL, ev(hits)
    if not found_settings:
        return NA, "no permissions block found"
    return PASS, "no Bash(*) or bare * in allow"


@check("C02", "Permissions", "defaultMode is not bypassPermissions", BLOCKER,
       "Set defaultMode to default or acceptEdits so the agent must ask before risky work.",
       lite=True)
def c02(c):
    hits = []
    found = False
    for f, data in iter_settings(c):
        allow, deny, mode = permissions_of(data)
        if mode:
            found = True
        if isinstance(mode, str) and mode.strip() == "bypassPermissions":
            hits.append("%s defaultMode=bypassPermissions" % f)
        # also a top-level disable flag
        for key in ("dangerouslyDisableSandbox", "disableAllPermissions", "dangerouslySkipPermissions"):
            if data.get(key) is True or (isinstance(data.get("permissions"), dict) and data["permissions"].get(key) is True):
                hits.append("%s %s=true" % (f, key))
                found = True
    if hits:
        return FAIL, ev(hits)
    if not found:
        return NA, "no defaultMode set"
    return PASS, "defaultMode is not bypassPermissions"


@check("C03", "Permissions", "Slash commands do not set allowed-tools to Bash(*)", BLOCKER,
       "List the exact commands the skill or slash command may run, with a tight pattern. Do not use Bash(*).",
       lite=True)
def c03(c):
    hits = []
    files = [f for f in c.files if COMMAND_MD.search(f)]
    for f in files:
        meta, _ = frontmatter(c.read(f))
        tools = meta.get("allowed-tools") or meta.get("allowed_tools") or ""
        parts = re.split(r"\s+", tools.strip()) if tools else []
        # also quoted lists
        for p in parts:
            if BASH_STAR.match(p.strip().strip("'\"")):
                hits.append("%s allowed-tools %s" % (f, p))
        # bare Bash(*) inside the value
        if re.search(r"\bBash\s*\(\*\)", tools) or re.search(r"(?i)(^|\s)\*(?=\s|$)", tools):
            if f not in " ".join(hits):
                hits.append("%s allowed-tools has Bash(*) or *" % f)
    if not files:
        return NA, "no slash command files"
    return (FAIL, ev(hits)) if hits else (PASS, "no Bash(*) on commands")


@check("D01", "Hooks and commands", "Injected !`commands` end with || true so a failed command does not abort", IMPORTANT,
       "Add || true at the end of each injected command, for example !`git status --short || true`.",
       lite=True)
def d01(c):
    hits = []
    found = False
    for f in c.agent_files():
        if not f.endswith(".md") and not f.endswith(".mdc"):
            continue
        text = c.read(f)
        for m in INJECT.finditer(text):
            found = True
            cmd = m.group(1).strip()
            if not re.search(r"\|\|\s*true\s*$", cmd):
                hits.append("%s:%d" % (f, line_of(text, m.start())))
    if hits:
        return FAIL, ev(hits)
    if not found:
        return NA, "no injected commands"
    return PASS, "injected commands end with || true"


@check("D02", "Hooks and commands", "Injected !`commands` do not use $ARGUMENTS", BLOCKER,
       "Do not put $ARGUMENTS inside !`...`. Read arguments in the body of the command file instead.",
       lite=True)
def d02(c):
    hits = []
    found = False
    for f in c.agent_files():
        if not f.endswith(".md") and not f.endswith(".mdc"):
            continue
        text = c.read(f)
        for m in INJECT.finditer(text):
            found = True
            if "$ARGUMENTS" in m.group(1):
                hits.append("%s:%d" % (f, line_of(text, m.start())))
    if hits:
        return FAIL, ev(hits)
    if not found:
        return NA, "no injected commands"
    return PASS, "no $ARGUMENTS in injected commands"


@check("D03", "Hooks and commands", "Hook scripts do not pipe curl or wget to a shell, or call eval, exec, or pickle.loads", BLOCKER,
       "Rewrite the hook so it reads a local file you control. Never pipe a download to a shell.",
       lite=True)
def d03(c):
    hits = []
    files = [f for f in c.files if HOOK_FILE.search(f) or (c.is_agent(f) and f.endswith((".sh", ".py", ".js")))]
    # also hook command strings in settings
    texts = [(f, c.read(f)) for f in files]
    for f, data in iter_settings(c):
        for event, cmd in hook_commands(data):
            texts.append(("%s hook %s" % (f, event), cmd))
    found = False
    for label, text in texts:
        if not text:
            continue
        if "hook" in label.lower() or HOOK_FILE.search(label) or label.endswith(".sh"):
            found = True
        for rx, kind in HOOK_PIPE:
            for m in rx.finditer(text):
                hits.append("%s:%d (%s)" % (label, line_of(text, m.start()) if "\n" in text else 1, kind))
                found = True
    if hits:
        return FAIL, ev(hits)
    if not found:
        return NA, "no hook scripts or hook commands"
    return PASS, "no curl|sh, eval, exec, or pickle.loads in hooks"


@check("E01", "Skills", "Dangerous skills set disable-model-invocation", IMPORTANT,
       "Add disable-model-invocation: true in the skill frontmatter so the model cannot run it on its own.",
       lite=True)
def e01(c):
    hits = []
    found = False
    for f in c.skills():
        meta, body = frontmatter(c.read(f))
        name = meta.get("name") or os.path.basename(os.path.dirname(f))
        desc = meta.get("description") or ""
        blob = name + " " + desc + " " + body[:2000]
        if DANGER_SKILL.search(blob) or DANGER_SKILL.search(f):
            found = True
            flag = str(meta.get("disable-model-invocation") or meta.get("disable_model_invocation") or "").lower()
            if flag not in {"true", "yes", "1"}:
                hits.append(f)
    if hits:
        return FAIL, ev(hits)
    if not found:
        return NA, "no skills that look like deploy, publish or destroy"
    return PASS, "dangerous skills disable model invocation"


LITE_IDS = [cid for cid, meta in CHECKS.items() if meta["lite"]]
ALL_IDS = list(CHECKS.keys())

MANUAL_LITE = [
    ("M01", "Who is allowed to install new skills, hooks or MCP servers in this repo?"),
    ("M02", "Have you rotated every key that ever appeared in a chat log, a commit or a ticket?"),
    ("M03", "If a hook or skill failed, would a person see the failure (a log, a chat message or a CI check)?"),
]
MANUAL_PAID = MANUAL_LITE


def run_checks(c, ids):
    results = []
    for cid in ids:
        meta = CHECKS[cid]
        try:
            status, detail = meta["fn"](c)
        except Exception as e:
            status, detail = FAIL, "scanner error: %s" % e
        results.append({
            "id": cid,
            "area": meta["area"],
            "title": meta["title"],
            "severity": meta["severity"],
            "fix": meta["fix"],
            "status": status,
            "detail": detail,
        })
    return results


def verdict(results):
    blockers = [r for r in results if r["status"] == FAIL and r["severity"] == BLOCKER]
    important = [r for r in results if r["status"] == FAIL and r["severity"] == IMPORTANT]
    notes = [r for r in results if r["status"] == FAIL and r["severity"] == NOTE]
    if blockers:
        return "NO-GO"
    if important:
        return "GO WITH RISKS"
    if notes:
        return "GO WITH RISKS"
    return "GO"


def to_markdown(results, root, lite, call):
    failed = [r for r in results if r["status"] == FAIL]
    passed = [r for r in results if r["status"] == PASS]
    na = [r for r in results if r["status"] == NA]
    lines = [
        "# Agent safety scan",
        "",
        "Root: `%s`" % root,
        "Mode: %s" % ("lite (12 checks)" if lite else "full"),
        "Verdict: **%s**" % call,
        "",
        "Failed: %d. Passed: %d. Not applicable: %d." % (len(failed), len(passed), len(na)),
        "",
    ]
    if failed:
        lines.append("## Findings")
        lines.append("")
        lines.append("| ID | Severity | Check | Detail |")
        lines.append("|---|---|---|---|")
        for r in failed:
            det = r["detail"].replace("|", "\\|")
            lines.append("| %s | %s | %s | %s |" % (r["id"], r["severity"], r["title"].replace("|", "\\|"), det))
        lines.append("")
        lines.append("## Suggested fixes")
        lines.append("")
        for r in failed:
            lines.append("- **%s:** %s" % (r["id"], r["fix"]))
        lines.append("")
    lines.append("## Manual questions the scan cannot answer")
    lines.append("")
    qs = MANUAL_LITE if lite else MANUAL_PAID
    for qid, q in qs:
        lines.append("- **%s:** %s" % (qid, q))
    lines.append("")
    lines.append("The scan uses patterns, so it can be wrong. Open each finding and label it confirmed or false alarm before you treat it as a blocker.")
    lines.append("")
    return "\n".join(lines)


def to_text(results, root, lite, call):
    failed = [r for r in results if r["status"] == FAIL]
    passed = [r for r in results if r["status"] == PASS]
    na = [r for r in results if r["status"] == NA]
    out = []
    out.append("Agent safety scan")
    out.append("Root: %s" % root)
    out.append("Mode: %s" % ("lite (12 checks)" if lite else "full"))
    out.append("Verdict: %s" % call)
    out.append("Failed: %d. Passed: %d. Not applicable: %d." % (len(failed), len(passed), len(na)))
    out.append("")
    if failed:
        out.append("Findings:")
        for r in failed:
            out.append("- %s [%s] %s: %s" % (r["id"], r["severity"], r["title"], r["detail"]))
        out.append("")
        out.append("Suggested fixes:")
        for r in failed:
            out.append("- %s: %s" % (r["id"], r["fix"]))
        out.append("")
    out.append("Manual questions the scan cannot answer:")
    qs = MANUAL_LITE if lite else MANUAL_PAID
    for qid, q in qs:
        out.append("- %s: %s" % (qid, q))
    out.append("")
    out.append("The scan uses patterns, so it can be wrong. Open each finding and label it confirmed or false alarm before you treat it as a blocker.")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Scan a repo's agent setup for injection, secret and permission problems. Reads files only.")
    ap.add_argument("root", help="Repo root to scan")
    ap.add_argument("--lite", action="store_true", default=True, help="The free sample always runs the 12-check set")
    ap.add_argument("--json", metavar="FILE", help="Write a JSON report to FILE")
    ap.add_argument("--markdown", metavar="FILE", help="Write a Markdown report to FILE")
    ap.add_argument("--only", metavar="AREA", help="Run one area only (Secrets, Injection, Permissions, 'Hooks and commands', Skills, MCP, 'Instruction files')")
    ap.add_argument("--ids", metavar="IDS", help="Comma-separated check ids, for tests")
    args = ap.parse_args(argv)

    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        print("Not a folder: %s" % root, file=sys.stderr)
        return 2

    ids = ALL_IDS
    lite = True  # free sample: always 12 checks
    if lite:
        ids = list(LITE_IDS)
    if args.ids:
        want = [x.strip() for x in args.ids.split(",") if x.strip()]
        ids = [i for i in ids if i in want]
    if args.only:
        want_area = args.only.strip().lower()
        ids = [i for i in ids if CHECKS[i]["area"].lower() == want_area]
        if not ids:
            print("No checks in area %r. Areas: %s" % (
                args.only, ", ".join(sorted({CHECKS[i]['area'] for i in CHECKS}))
            ), file=sys.stderr)
            return 2

    c = Ctx(root)
    results = run_checks(c, ids)
    call = verdict(results)
    text = to_text(results, root, lite, call)
    print(text)

    if args.json:
        payload = {
            "root": root,
            "lite": lite,
            "verdict": call,
            "results": results,
            "manual": MANUAL_LITE if lite else MANUAL_PAID,
        }
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write(to_markdown(results, root, lite, call))
            f.write("\n")

    # Exit 1 on NO-GO, 0 otherwise (GO WITH RISKS is still a completed scan).
    return 1 if call == "NO-GO" else 0


if __name__ == "__main__":
    sys.exit(main())
