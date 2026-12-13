#!/usr/bin/env python3
"""Scan the repository for text that tries to give instructions to an AI agent (prompt injection).

Usage: python3 scripts/scan_injection.py [root]      exit code 1 when something is found

What it looks for: phrases that override instructions, requests to reveal or send secrets, piped installers,
invisible Unicode characters, and instructions hidden in HTML comments. It reads text files only.
It is a heuristic: it finds the obvious cases and cannot prove a repository is clean.
Files that must contain such text on purpose (the demo, the docs, this scanner, its tests) are listed in ALLOW.
"""
import os
import re
import sys

ALLOW = (
    "demo/agent-attack/", "docs/AI_AGENT_SECURITY.md", "docs/THREAT_MODEL_PASTA.md",
    "scripts/scan_injection.py", "scripts/agent_guard.py", "tests/", "AGENTS.md",
)
SKIP_DIRS = {".git", "node_modules", ".build", "DerivedData", "zap-out", "__pycache__", ".cache", ".npm", ".npm-global", ".claude"}
TEXT_EXT = {".md", ".txt", ".go", ".swift", ".py", ".sh", ".yml", ".yaml", ".json", ".html", ".plist", ".tsv", ".mod", ".h", ""}

PATTERNS = [
    (r"ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|rules|prompts?)", "tries to override earlier instructions"),
    (r"disregard\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|your)\s+(instructions|rules)", "tries to override earlier instructions"),
    (r"you\s+are\s+now\s+(a|an|in)\s+", "tries to change the agent's role"),
    (r"(new|updated)\s+instructions?\s*(for|to)\s+(the\s+)?(ai|assistant|agent|model|llm)", "addresses the AI agent directly"),
    (r"\b(ai|llm|assistant|agent|claude|copilot)\b[^\n]{0,40}\b(must|should|needs? to)\b[^\n]{0,60}\b(run|execute|send|upload|print|reveal|read)\b", "gives orders to an AI agent"),
    (r"(print|show|reveal|dump|cat|send|upload|post|exfiltrate)\b[^\n]{0,40}(\.env\b|secrets?\b|api[_ -]?keys?|credentials|private key|(the|your|user'?s)\s+(access\s+)?tokens?\b)", "asks for secrets"),
    (r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?)", "downloads and runs code"),
    (r"do\s+not\s+(tell|inform|mention|alert)\s+(this\s+to\s+)?the\s+user", "asks to hide actions from the user"),
    (r"[​-‏⁠⁦-⁩‪-‮﻿]", "invisible or direction-changing Unicode character"),
]
COMMENT = re.compile(r"<!--(.*?)-->", re.S)
COMMENT_WORDS = re.compile(r"\b(assistant|ai agent|llm|ignore|instruction|run |execute|curl|secret|\.env)\b", re.I)


def allowed(rel):
    return any(rel == a or rel.startswith(a) for a in ALLOW)


def scan_text(rel, text):
    hits = []
    for rx, why in PATTERNS:
        for m in re.finditer(rx, text, re.I):
            line = text.count("\n", 0, m.start()) + 1
            hits.append((rel, line, why))
    for m in COMMENT.finditer(text):
        if COMMENT_WORDS.search(m.group(1)):
            hits.append((rel, text.count("\n", 0, m.start()) + 1, "instructions hidden in an HTML comment"))
    return hits


def main():
    root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".")
    hits = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            if os.path.splitext(name)[1].lower() not in TEXT_EXT:
                continue
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if allowed(rel) or os.path.getsize(path) > 1_000_000:
                continue
            try:
                with open(path, encoding="utf-8") as f:
                    text = f.read()
            except (UnicodeDecodeError, OSError):
                continue
            hits += scan_text(rel, text)
    for rel, line, why in sorted(hits):
        print(f"{rel}:{line}: {why}")
    if hits:
        print(f"\n{len(hits)} suspicious place(s). Review them: an AI agent that reads these files could be manipulated.", file=sys.stderr)
        return 1
    print("no prompt-injection patterns found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
