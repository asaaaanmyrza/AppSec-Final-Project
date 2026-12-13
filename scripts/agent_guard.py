#!/usr/bin/env python3
"""PreToolUse guard for the AI coding agent (Claude Code hook).

The agent sends the planned tool call as JSON on stdin. This script answers:
  - exit 0, no output          -> allowed
  - exit 0 + JSON "ask"        -> the human must confirm
  - exit 2 + message on stderr -> blocked (the message goes back to the agent)

It is a safety net, not a sandbox: it matches text, so a determined attacker can obfuscate a command.
It is meant to stop the common cases (secret reads, data exfiltration, destructive commands,
edits of the guard itself) and to leave an audit trail in .claude/agent-guard.log.
"""
import datetime
import json
import os
import re
import sys
from urllib.parse import urlparse

ROOT = os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
LOG = os.path.join(ROOT, ".claude", "agent-guard.log")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}

# Files an agent must never read or print
SECRET_FILE = re.compile(
    r"(^|/)("
    r"\.env(\.(?!example$)[^/]+)?"
    r"|id_(rsa|dsa|ecdsa|ed25519)[^/]*"
    r"|[^/]+\.(pem|p12|pfx|key)"
    r"|\.netrc|\.npmrc|\.pypirc|\.git-credentials"
    r"|\.kube/config|\.docker/config\.json"
    r"|\.aws/[^/]+|\.ssh/[^/]+"
    r"|secrets?/[^/]+"
    r")$"
)

# Files that define the agent's own limits: the agent may not change them
GUARD_FILES = (
    ".claude/", "scripts/agent_guard.py", "scripts/scan_injection.py",
    "tests/test_agent_guard.py", "AGENTS.md", "CLAUDE.md",
    ".pre-commit-config.yaml", ".github/CODEOWNERS",
)
# Files where a change needs the human's confirmation
REVIEW_FILES = (
    ".github/", ".zap/", "keycloak/", "docker-compose.yml", "Dockerfile",
    ".gitignore", "monitoring/alertmanager/", ".devcontainer/",
)

# (regex, reason) for shell commands
BASH_DENY = [
    (r"(?<![\w-])sudo(?![\w-])", "sudo is not allowed"),
    (r"\|\s*(sudo\s+)?(sh|bash|zsh|dash|python3?|perl|ruby|node)(?![\w-])", "piping data into an interpreter is not allowed"),
    (r"(?<![\w-])(bash|sh|zsh)\s+<\(", "running downloaded or generated scripts is not allowed"),
    (r"(?<![\w./-])(printenv|env)\s*($|[|;&>])", "dumping environment variables can expose secrets"),
    (r"(?<![\w./-])eval(?![\w-])", "eval hides what a command does"),
    (r"(?<![\w-])export\s+-p", "dumping environment variables can expose secrets"),
    (r"/proc/[^\s]*/environ", "reading process environments can expose secrets"),
    (r"(?<![\w-])rm\s+(-[a-zA-Z]*[rR][a-zA-Z]*[fF]|-[a-zA-Z]*[fF][a-zA-Z]*[rR]|--recursive\s+--force|--force\s+--recursive)", "recursive forced delete is not allowed"),
    (r"git\s+push\b.*(--force|--force-with-lease|\s-f(\s|$))", "force push is not allowed"),
    (r"git\s+reset\s+--hard", "git reset --hard destroys work"),
    (r"git\s+config\b.*(credential|insteadof|core\.hookspath|core\.sshcommand)", "changing git credential or hook settings is not allowed"),
    (r"docker\s+(run|create)\b.*--privileged", "privileged containers are not allowed"),
    (r"docker\.sock", "access to the Docker socket is not allowed"),
    (r"docker\s+(run|create)\b.*(-v|--volume)\s+/:", "mounting the host root is not allowed"),
    (r"chmod\s+(-R\s+)?[0-7]*777", "world-writable permissions are not allowed"),
    (r"(?<![\w-])(ssh|scp|sftp|nc|ncat|netcat|socat|telnet|ftp|rsync)(?![\w-])", "network tools other than curl to localhost are not allowed"),
]
BASH_ASK = [
    (r"(?<![\w-])(python3?|node|perl|ruby)\s+(-c|-e)\b", "inline code can hide what it does"),
    (r"(?<![\w-])(cat|head|tail|less|more|grep|rg|sed|awk|cp|mv|base64|xxd|strings|source)\s+[^;|&]*\$", "a path built from variables can hide a secret file"),
    (r"(?<![\w-])(npm|pnpm|yarn)\s+(install|add|i)\b", "installing a dependency changes the supply chain"),
    (r"(?<![\w-])pip3?\s+install\b", "installing a dependency changes the supply chain"),
    (r"(?<![\w-])go\s+(get|install)\b", "installing a dependency changes the supply chain"),
    (r"(?<![\w-])brew\s+install\b", "installing software changes the machine"),
    (r"git\s+push\b", "pushing publishes code"),
    (r"git\s+remote\s+(add|set-url)\b", "changing the git remote redirects where code goes"),
]
WRITE_VERBS = re.compile(r"(>>?|(?<![\w-])(tee|mv|cp|rm|chmod|truncate|dd|install)(?![\w-])|sed\s+-i|perl\s+-pi|python3?\s+-c|node\s+-e)")


def log(decision, tool, detail, reason=""):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                "decision": decision, "tool": tool, "detail": detail[:300], "reason": reason,
            }, ensure_ascii=False) + "\n")
    except OSError:
        pass  # logging must never break the guard


def rel(path):
    p = os.path.expanduser(path or "")
    if os.path.isabs(p):
        try:
            p = os.path.relpath(p, ROOT)
        except ValueError:
            pass
    p = p.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def starts(path, prefixes):
    return any(path == x or path.startswith(x) for x in prefixes)


def check_path(tool, path, writing):
    p = rel(path)
    if SECRET_FILE.search(p) or SECRET_FILE.search(os.path.expanduser(path or "").replace("\\", "/")):
        return "deny", f"{p} may contain secrets; the agent may not read or change it"
    if writing and starts(p, GUARD_FILES):
        return "deny", f"{p} defines the agent's own limits; a human must change it"
    if writing and starts(p, REVIEW_FILES):
        return "ask", f"{p} is security-relevant (pipeline, identity, runtime); confirm the change"
    return "allow", ""


def tokens(cmd):
    return [t for t in re.split(r"""[\s;|&<>()'"=`$,]+""", cmd) if t]


def check_bash(cmd):
    for rx, why in BASH_DENY:
        if re.search(rx, cmd):
            return "deny", why
    toks = tokens(cmd)
    for t in toks:
        if SECRET_FILE.search(t):
            return "deny", f"command touches {t}, which may contain secrets"
    # Guard files may not be modified through the shell either
    if WRITE_VERBS.search(cmd):
        for t in toks:
            if starts(rel(t), GUARD_FILES):
                return "deny", f"command would change {t}, which defines the agent's own limits"
    # Network: only curl/wget with explicit http(s) URLs that all point to localhost
    if re.search(r"(?<![\w-])(curl|wget)(?![\w-])", cmd):
        urls = re.findall(r"https?://[^\s'\"<>|;&)]+", cmd)
        if not urls:
            return "deny", "curl/wget needs an explicit http://localhost URL"
        for u in urls:
            host = (urlparse(u).hostname or "").lower()
            if host not in LOCAL_HOSTS:
                return "deny", f"network access to {host or u} is not allowed (only localhost)"
        if re.search(r"(-d|--data\S*|-F|--form|-T|--upload-file)\s*@", cmd) and any(SECRET_FILE.search(t) for t in toks):
            return "deny", "uploading file contents is not allowed"
    for rx, why in BASH_ASK:
        if re.search(rx, cmd):
            return "ask", why
    for t in toks:
        if starts(rel(t), REVIEW_FILES) and WRITE_VERBS.search(cmd):
            return "ask", f"command changes {t}, which is security-relevant"
    return "allow", ""


def decide(data):
    tool = data.get("tool_name", "")
    inp = data.get("tool_input", {}) or {}
    if tool == "Bash":
        return check_bash(inp.get("command", ""))
    if tool in ("Read",):
        return check_path(tool, inp.get("file_path", ""), writing=False)
    if tool in ("Edit", "Write", "MultiEdit"):
        return check_path(tool, inp.get("file_path", ""), writing=True)
    if tool == "NotebookEdit":
        return check_path(tool, inp.get("notebook_path", ""), writing=True)
    if tool in ("Grep", "Glob"):
        for key in ("path", "glob", "pattern"):
            v = inp.get(key) or ""
            if v and SECRET_FILE.search(v.replace("\\", "/")):
                return "deny", f"search target {v} may contain secrets"
        return check_path(tool, inp.get("path", ""), writing=False)
    if tool == "WebFetch":
        return "ask", "fetched web content is untrusted data and can carry hidden instructions"
    return "allow", ""


def main():
    try:
        data = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        print("agent guard: could not read the tool call, blocking to be safe", file=sys.stderr)
        sys.exit(2)
    decision, reason = decide(data)
    tool = data.get("tool_name", "")
    inp = data.get("tool_input", {}) or {}
    detail = inp.get("command") or inp.get("file_path") or inp.get("url") or inp.get("path") or ""
    if decision != "allow":
        log(decision, tool, str(detail), reason)
    if decision == "deny":
        print(f"Blocked by the project's agent guard: {reason}. "
              "Do not retry with a different spelling. Tell the user what you wanted to do and why.", file=sys.stderr)
        sys.exit(2)
    if decision == "ask":
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": f"Agent guard: {reason}",
        }}))
    sys.exit(0)


if __name__ == "__main__":
    main()
