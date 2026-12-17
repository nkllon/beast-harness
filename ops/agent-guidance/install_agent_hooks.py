#!/usr/bin/env python3
"""Install beast-peer hooks and guidance for every interactive agent family.

Dry run by default: prints every file it would change. ``--apply`` makes the changes,
writing a timestamped ``.bak-beast-peer-*`` backup next to each file first. Idempotent:
re-running replaces its own entries and guidance block instead of duplicating them.

Changes (all user-level, none in any repository):
  ~/.local/bin/beast-peer                      copy of beast_peer.py (0755)
  ~/.claude/settings.json                      hooks.SessionStart + hooks.UserPromptSubmit
  ~/.codex/hooks.json                          hooks.SessionStart + hooks.UserPromptSubmit
  ~/.gemini/settings.json                      hooks.SessionStart + hooks.BeforeAgent (Gemini CLI)
  ~/.kiro/agents/beast-default.json            kiro_default equivalent + agentSpawn/userPromptSubmit
  kiro-cli settings chat.defaultAgent          beast-default
  ~/.claude/CLAUDE.md, ~/.codex/AGENTS.md,
  ~/.gemini/GEMINI.md, ~/.kiro/steering/beast-harness.md
                                               "Beast Network peers and doorbells" block
No credentials are read or written. Antigravity IDE has no hook mechanism we could
verify; it gets the GEMINI.md block and is covered by the unacked-doorbell alert.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
HOME = Path.home()
BIN = HOME / ".local" / "bin" / "beast-peer"
MARK = "beast-peer hook"
BEGIN = "<!-- beast-peer:begin -->"
END = "<!-- beast-peer:end -->"
STAMP = time.strftime("%Y%m%d%H%M%S")


def _cmd(family: str, event: str, *extra: str) -> str:
    return " ".join([str(BIN), "hook", "--family", family, "--event", event, *extra])


def _merge_hooks(cfg: dict[str, Any], events: dict[str, str], timeout: int) -> dict[str, Any]:
    hooks = cfg.setdefault("hooks", {})
    for event, command in events.items():
        entries = [
            e
            for e in hooks.get(event, [])
            if not any(MARK in str(h.get("command", "")) for h in e.get("hooks", []))
        ]
        entries.append({"hooks": [{"type": "command", "command": command, "timeout": timeout}]})
        hooks[event] = entries
    return cfg


def _json_change(path: Path, events: dict[str, str], timeout: int) -> tuple[str, str]:
    before = path.read_text(encoding="utf-8") if path.exists() else "{}"
    cfg = json.loads(before or "{}")
    after = json.dumps(_merge_hooks(cfg, events, timeout), indent=2) + "\n"
    return before, after


def _md_change(path: Path, block: str) -> tuple[str, str]:
    before = path.read_text(encoding="utf-8") if path.exists() else ""
    wrapped = f"{BEGIN}\n{block.strip()}\n{END}\n"
    if BEGIN in before and END in before:
        head, rest = before.split(BEGIN, 1)
        tail = rest.split(END, 1)[1].lstrip("\n")
        after = head + wrapped + tail
    else:
        after = before.rstrip("\n") + "\n\n" + wrapped
    return before, after


def plan() -> list[tuple[Path, str, str]]:
    changes: list[tuple[Path, str, str]] = []
    src = (HERE / "beast_peer.py").read_text(encoding="utf-8")
    changes.append((BIN, BIN.read_text(encoding="utf-8") if BIN.exists() else "", src))
    changes.append(
        (
            HOME / ".claude" / "settings.json",
            *_json_change(
                HOME / ".claude" / "settings.json",
                {
                    "SessionStart": _cmd("claude-code", "session-start"),
                    "UserPromptSubmit": _cmd("claude-code", "prompt"),
                },
                30,
            ),
        )
    )
    changes.append(
        (
            HOME / ".codex" / "hooks.json",
            *_json_change(
                HOME / ".codex" / "hooks.json",
                {
                    "SessionStart": _cmd("codex", "session-start"),
                    "UserPromptSubmit": _cmd("codex", "prompt"),
                },
                30,
            ),
        )
    )
    changes.append(
        (
            HOME / ".gemini" / "settings.json",
            *_json_change(
                HOME / ".gemini" / "settings.json",
                {
                    "SessionStart": _cmd("antigravity", "session-start"),
                    "BeforeAgent": _cmd("antigravity", "prompt", "--event-name", "BeforeAgent"),
                },
                30000,  # Gemini CLI hook timeouts are milliseconds
            ),
        )
    )
    kiro_agent = HOME / ".kiro" / "agents" / "beast-default.json"
    agent = {
        "name": "beast-default",
        "description": "Kiro default agent plus Beast Network peer doorbell hooks",
        "tools": ["*"],
        "allowedTools": [],
        "resources": ["file://~/.kiro/steering/**/*.md"],
        "useLegacyMcpJson": True,
        "hooks": {
            "agentSpawn": [
                {"command": _cmd("kiro", "session-start", "--format", "plain"), "timeout_ms": 30000}
            ],
            "userPromptSubmit": [
                {"command": _cmd("kiro", "prompt", "--format", "plain"), "timeout_ms": 30000}
            ],
        },
    }
    changes.append(
        (
            kiro_agent,
            kiro_agent.read_text(encoding="utf-8") if kiro_agent.exists() else "",
            json.dumps(agent, indent=2) + "\n",
        )
    )
    block = (HERE / "beast-peers.md").read_text(encoding="utf-8")
    for md in (
        HOME / ".claude" / "CLAUDE.md",
        HOME / ".codex" / "AGENTS.md",
        HOME / ".gemini" / "GEMINI.md",
        HOME / ".kiro" / "steering" / "beast-harness.md",
    ):
        changes.append((md, *_md_change(md, block)))
    return changes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
    args = parser.parse_args()
    changes = plan()
    for path, before, after in changes:
        state = "unchanged" if before == after else ("create" if not before else "update")
        print(f"{state:>9}  {path}")
    print(f"{'set':>9}  kiro-cli settings chat.defaultAgent beast-default")
    if not args.apply:
        print("\nDry run. Re-run with --apply to make these changes (backups are written first).")
        return 0
    for path, before, after in changes:
        if before == after:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            shutil.copy2(path, path.with_name(f"{path.name}.bak-beast-peer-{STAMP}"))
        path.write_text(after, encoding="utf-8")
        if path == BIN:
            path.chmod(0o755)
    try:
        subprocess.run(
            ["kiro-cli", "settings", "chat.defaultAgent", "beast-default"], check=False, timeout=30
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"kiro-cli not updated ({type(exc).__name__}); set chat.defaultAgent by hand.")
    print("Applied.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
