#!/usr/bin/env python3
"""Install beast-peer hooks and guidance for every interactive agent family.

Dry run by default: prints every file it would change. ``--apply`` makes the changes,
writing a unique ``.bak-beast-peer-*`` backup next to each existing file first, and
replacing files atomically. Idempotent: re-running replaces only its own hook commands
and its own marked guidance block; other hooks, matchers and settings are preserved.

Changes (all user-level, none in any repository):
  ~/.local/bin/beast-peer                      copy of beast_peer.py (0755)
  ~/.claude/settings.json                      hooks.SessionStart + hooks.UserPromptSubmit
  ~/.codex/hooks.json                          hooks.SessionStart + hooks.UserPromptSubmit
  ~/.gemini/settings.json                      hooks.SessionStart + hooks.BeforeAgent (Gemini CLI)
  ~/.claude/CLAUDE.md, ~/.codex/AGENTS.md,
  ~/.gemini/GEMINI.md, ~/.kiro/steering/beast-harness.md
                                               marked "Beast Network peers and doorbells" block
With --kiro (opt in, because Kiro CLI hooks live in an agent config):
  ~/.kiro/agents/beast-default.json            managed agent with agentSpawn/userPromptSubmit
                                               hooks (refuses to overwrite an unmanaged file)
  kiro-cli settings chat.defaultAgent          beast-default, only if unset or kiro_default
No credentials are read or written. Antigravity IDE has no hook mechanism we could
verify; it gets the GEMINI.md block and is covered by the unacked-doorbell alert.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
HOME = Path.home()
BIN = HOME / ".local" / "bin" / "beast-peer"
BEGIN = "<!-- beast-peer:begin -->"
END = "<!-- beast-peer:end -->"
KIRO_MANAGED = "managed-by: beast-peer install_agent_hooks.py"
STAMP = f"{time.strftime('%Y%m%d%H%M%S')}-{os.getpid()}"


class InstallError(RuntimeError):
    pass


def _cmd(family: str, event: str, *extra: str) -> str:
    return " ".join(
        shlex.quote(p) for p in [str(BIN), "hook", "--family", family, "--event", event, *extra]
    )


def _is_ours(hook: Any) -> bool:
    """True only for a command that runs a beast-peer executable's `hook` subcommand."""
    if not isinstance(hook, dict):
        return False
    try:
        argv = shlex.split(str(hook.get("command", "")))
    except ValueError:
        return False
    return len(argv) >= 2 and os.path.basename(argv[0]) == "beast-peer" and argv[1] == "hook"


def _merge_hooks(cfg: dict[str, Any], events: dict[str, str], timeout: int) -> dict[str, Any]:
    hooks = cfg.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise InstallError("existing 'hooks' setting is not an object")
    for event, command in events.items():
        kept: list[Any] = []
        for entry in hooks.get(event, []) or []:
            if not isinstance(entry, dict) or not isinstance(entry.get("hooks"), list):
                kept.append(entry)
                continue
            others = [h for h in entry["hooks"] if not _is_ours(h)]
            if others:
                kept.append({**entry, "hooks": others})  # keep matcher and sibling hooks
            elif len(others) == len(entry["hooks"]):
                kept.append(entry)
        kept.append({"hooks": [{"type": "command", "command": command, "timeout": timeout}]})
        hooks[event] = kept
    return cfg


def _json_change(path: Path, events: dict[str, str], timeout: int) -> tuple[str, str]:
    before = path.read_text(encoding="utf-8") if path.exists() else ""
    try:
        cfg = json.loads(before or "{}")
    except json.JSONDecodeError as exc:
        raise InstallError(f"{path} is not valid JSON; fix it first ({exc})") from exc
    if not isinstance(cfg, dict):
        raise InstallError(f"{path} is not a JSON object")
    after = json.dumps(_merge_hooks(cfg, events, timeout), indent=2) + "\n"
    return before, after


def _md_change(path: Path, block: str) -> tuple[str, str]:
    before = path.read_text(encoding="utf-8") if path.exists() else ""
    wrapped = f"{BEGIN}\n{block.strip()}\n{END}\n"
    n_begin, n_end = before.count(BEGIN), before.count(END)
    if n_begin == 0 and n_end == 0:
        return before, before.rstrip("\n") + "\n\n" + wrapped
    if n_begin != 1 or n_end != 1 or before.index(BEGIN) > before.index(END):
        raise InstallError(f"{path} has a damaged beast-peer block; fix the markers by hand")
    head, rest = before.split(BEGIN, 1)
    tail = rest.split(END, 1)[1].lstrip("\n")
    return before, head + wrapped + tail


def _kiro_change() -> tuple[Path, str, str]:
    path = HOME / ".kiro" / "agents" / "beast-default.json"
    before = path.read_text(encoding="utf-8") if path.exists() else ""
    if before and KIRO_MANAGED not in before:
        raise InstallError(f"{path} exists and is not managed by this installer; not touching it")
    agent = {
        "name": "beast-default",
        "description": f"Kiro default agent plus Beast Network doorbell hooks ({KIRO_MANAGED})",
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
    return path, before, json.dumps(agent, indent=2) + "\n"


def plan(*, kiro: bool) -> list[tuple[Path, str, str]]:
    changes: list[tuple[Path, str, str]] = []
    src = (HERE / "beast_peer.py").read_text(encoding="utf-8")
    changes.append((BIN, BIN.read_text(encoding="utf-8") if BIN.exists() else "", src))
    for path, events, timeout in (
        (
            HOME / ".claude" / "settings.json",
            {
                "SessionStart": _cmd("claude-code", "session-start"),
                "UserPromptSubmit": _cmd("claude-code", "prompt"),
            },
            30,
        ),
        (
            HOME / ".codex" / "hooks.json",
            {
                "SessionStart": _cmd("codex", "session-start"),
                "UserPromptSubmit": _cmd("codex", "prompt"),
            },
            30,
        ),
        (
            HOME / ".gemini" / "settings.json",
            {
                "SessionStart": _cmd("antigravity", "session-start"),
                "BeforeAgent": _cmd("antigravity", "prompt", "--event-name", "BeforeAgent"),
            },
            30000,  # Gemini CLI hook timeouts are milliseconds
        ),
    ):
        changes.append((path, *_json_change(path, events, timeout)))
    if kiro:
        changes.append(_kiro_change())
    block = (HERE / "beast-peers.md").read_text(encoding="utf-8")
    for md in (
        HOME / ".claude" / "CLAUDE.md",
        HOME / ".codex" / "AGENTS.md",
        HOME / ".gemini" / "GEMINI.md",
        HOME / ".kiro" / "steering" / "beast-harness.md",
    ):
        changes.append((md, *_md_change(md, block)))
    return changes


def _atomic_write(path: Path, text: str, mode: int | None) -> None:
    path = path.resolve() if path.is_symlink() else path  # keep symlinked dotfiles linked
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        shutil.copy2(path, path.with_name(f"{path.name}.bak-beast-peer-{STAMP}"))
        mode = mode if mode is not None else path.stat().st_mode & 0o777
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, mode if mode is not None else 0o644)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _kiro_default_agent() -> tuple[bool, str]:
    proc = subprocess.run(
        ["kiro-cli", "settings", "chat.defaultAgent"], capture_output=True, text=True, timeout=30
    )
    out = (proc.stdout + proc.stderr).strip()
    if "No value" in out:
        return True, ""
    return proc.returncode == 0, proc.stdout.strip().strip('"')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
    parser.add_argument("--kiro", action="store_true", help="also install the Kiro CLI agent hooks")
    args = parser.parse_args()
    try:
        changes = plan(kiro=args.kiro)  # validates everything before any write
    except InstallError as exc:
        print(f"install_agent_hooks: {exc}")
        return 2
    for path, before, after in changes:
        state = "unchanged" if before == after else ("create" if not before else "update")
        print(f"{state:>9}  {path}")
    if args.kiro:
        print(f"{'set':>9}  kiro-cli settings chat.defaultAgent beast-default (if unset)")
    if not args.apply:
        print("\nDry run. Re-run with --apply to make these changes (backups are written first).")
        return 0
    for path, before, after in changes:
        if before != after:
            _atomic_write(path, after, 0o755 if path == BIN else None)
    if args.kiro:
        try:
            ok, current = _kiro_default_agent()
            if ok and current in {"", "kiro_default"}:
                proc = subprocess.run(
                    ["kiro-cli", "settings", "chat.defaultAgent", "beast-default"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if proc.returncode != 0:
                    print(f"kiro-cli settings failed: {proc.stderr.strip()[:200]}")
                    return 1
                print(f"Kiro default agent: {current or '(unset)'} -> beast-default")
            elif current != "beast-default":
                print(f"Kiro default agent is {current!r}; left alone (add the hooks there).")
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"kiro-cli not updated ({type(exc).__name__}); set chat.defaultAgent by hand.")
            return 1
    print("Applied.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
