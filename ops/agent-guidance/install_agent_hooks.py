#!/usr/bin/env python3
"""Install beast-peer hooks and guidance for every interactive agent family.

Dry run by default: prints every file it would change. ``--apply`` makes the changes,
writing a unique private (0600) ``.bak-beast-peer-*`` backup next to each existing file
first, and replacing files atomically. Idempotent: re-running replaces only hook commands
that are exactly ones this installer writes, and its own marked guidance block; other
hooks (including hand-written beast-peer ones), matchers and settings are preserved.
It refuses, before writing anything, to replace an executable or Kiro agent it does not
manage, or to rewrite a hooks setting whose shape it does not understand.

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
With --kiro-hooks (opt in; read by Kiro CLI V3 and the Kiro IDE):
  ~/.kiro/hooks/beast-doorbells.json           SessionStart + UserPromptSubmit + PostToolUse
                                               command hooks (refuses to overwrite an unmanaged
                                               file). PostToolUse is what reaches a Kiro session
                                               mid-task: after a tool call it surfaces each
                                               unread doorbell once per session (polling the
                                               server at most every
                                               KIRO_POST_TOOL_POLL_SECONDS). With --kiro too, CLI
                                               sessions on beast-default see start/prompt
                                               doorbells twice; --kiro-hooks-mid-task-only
                                               keeps only PostToolUse (no start/prompt in IDE).
No credentials are read or written. Antigravity IDE has no hook mechanism we could
verify; it gets the GEMINI.md block and is covered by the unacked-doorbell alert.

Mid-turn doorbells need no extra hook: the installed session-start hook tells Claude Code
and Codex sessions to keep ``beast-peer watch`` running as a background task; the
guidance block tells the Antigravity IDE (no hooks) how (see beast-peers.md).
Re-running this installer updates ~/.local/bin/beast-peer and the guidance block; the
hook commands themselves are unchanged.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import stat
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
KIRO_DESCRIPTION = f"Kiro default agent plus Beast Network doorbell hooks ({KIRO_MANAGED})"
KIRO_HOOKS_FILE = HOME / ".kiro" / "hooks" / "beast-doorbells.json"
KIRO_POST_TOOL_POLL_SECONDS = 20
BIN_MARKER = '"""beast-peer: automatic Beast Network peer membership and one-call doorbells.'
STAMP = f"{time.strftime('%Y%m%d%H%M%S')}-{os.getpid()}"


DESCRIPTION = "Install beast-peer hooks and guidance for every interactive agent family."


class InstallError(RuntimeError):
    pass


# Every hook command this installer writes; only exact matches are ever replaced.
HOOK_SPECS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "claude-start": ("claude-code", "session-start", ()),
    "claude-prompt": ("claude-code", "prompt", ()),
    "codex-start": ("codex", "session-start", ()),
    "codex-prompt": ("codex", "prompt", ()),
    "gemini-start": ("antigravity", "session-start", ()),
    "gemini-prompt": ("antigravity", "prompt", ("--event-name", "BeforeAgent")),
    "kiro-start": ("kiro", "session-start", ("--format", "plain")),
    "kiro-prompt": ("kiro", "prompt", ("--format", "plain")),
}


def _kiro_hooks_change(*, mid_task_only: bool = False) -> tuple[Path, str | None, str]:
    path = KIRO_HOOKS_FILE
    before = _read(path)
    if before is not None:
        try:
            current = json.loads(before)
            hooks = current["hooks"]
            # An empty list holds no hook of anyone's to protect.
            managed = isinstance(hooks, list) and all(
                isinstance(h, dict) and KIRO_MANAGED in str(h.get("description", "")) for h in hooks
            )
        except (json.JSONDecodeError, KeyError, TypeError):
            managed = False
        if not managed:
            raise InstallError(
                f"{path} exists and is not managed by this installer; not touching it"
            )
    note = f"Beast Network doorbells ({KIRO_MANAGED})"
    mid_task = f"env BEAST_PEER_POLL_SECONDS={KIRO_POST_TOOL_POLL_SECONDS} " + shlex.join(
        [str(BIN), "hook", "--family", "kiro", "--event", "prompt", "--event-name", "PostToolUse"]
    )
    doc = {
        "version": "v1",
        "hooks": [
            {
                "name": "Beast doorbells: session start",
                "description": note,
                "trigger": "SessionStart",
                "action": {"type": "command", "command": _cmd("kiro-start")},
                "timeout": 30,
            },
            {
                "name": "Beast doorbells: prompt",
                "description": note,
                "trigger": "UserPromptSubmit",
                "action": {"type": "command", "command": _cmd("kiro-prompt")},
                "timeout": 30,
            },
            {
                "name": "Beast doorbells: mid-task",
                "description": note,
                "trigger": "PostToolUse",
                "action": {"type": "command", "command": mid_task},
                "timeout": 30,
            },
        ],
    }
    if mid_task_only:  # opt-in for Kiro CLI users on beast-default (--kiro), which already injects
        doc["hooks"] = [h for h in doc["hooks"] if h["trigger"] == "PostToolUse"]
    after = json.dumps(doc, indent=2) + "\n"
    return path, before, after.replace("\n", _newline(before or ""))


def _argv(key: str) -> list[str]:
    family, event, extra = HOOK_SPECS[key]
    return [str(BIN), "hook", "--family", family, "--event", event, *extra]


def _cmd(key: str) -> str:
    return " ".join(shlex.quote(p) for p in _argv(key))


def _is_ours(hook: Any, command: str) -> bool:
    """True only for a hook running exactly the command this installer writes for this
    file and event; a hand-written beast-peer hook (other family, matcher) is kept."""
    if not isinstance(hook, dict) or not isinstance(hook.get("command"), str):
        return False
    try:
        return shlex.split(hook["command"]) == shlex.split(command)
    except ValueError:
        return False


def _merge_hooks(cfg: dict[str, Any], events: dict[str, str], timeout: int) -> dict[str, Any]:
    hooks = cfg.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise InstallError("existing 'hooks' setting is not an object")
    for event, command in events.items():
        current = hooks.get(event, [])
        if not isinstance(current, list):
            raise InstallError(f"existing hooks.{event} is not a list; fix it first")
        kept: list[Any] = []
        for entry in current:
            if not isinstance(entry, dict) or not isinstance(entry.get("hooks"), list):
                kept.append(entry)
                continue
            if "matcher" in entry:  # we never write matchers: a matcher entry is the user's
                kept.append(entry)
                continue
            others = [h for h in entry["hooks"] if not _is_ours(h, command)]
            if others:
                kept.append({**entry, "hooks": others})  # keep matcher and sibling hooks
            elif len(others) == len(entry["hooks"]):
                kept.append(entry)
        kept.append({"hooks": [{"type": "command", "command": command, "timeout": timeout}]})
        hooks[event] = kept
    return cfg


def _read(path: Path) -> str | None:
    """Exact text of a target, None if absent; anything unreadable stops the install.

    newline="" keeps CRLF as is, so comparisons and rewrites are byte-faithful.
    """
    if not (path.exists() or path.is_symlink()):
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)  # never hang on a FIFO
        with os.fdopen(fd, encoding="utf-8", newline="") as fh:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise InstallError(f"{path} is not a regular file; fix it first")
            return fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise InstallError(f"cannot read {path} ({type(exc).__name__}); fix it first") from exc


def _newline(text: str) -> str:
    """The file's own line ending, so generated content matches it (CRLF only if uniform)."""
    crlf = text.count("\r\n")
    return "\r\n" if crlf and crlf == text.count("\n") else "\n"


def _json_change(path: Path, events: dict[str, str], timeout: int) -> tuple[str | None, str]:
    before = _read(path)
    try:
        cfg = json.loads(before or "{}")
    except json.JSONDecodeError as exc:
        raise InstallError(f"{path} is not valid JSON; fix it first ({exc})") from exc
    if not isinstance(cfg, dict):
        raise InstallError(f"{path} is not a JSON object")
    after = json.dumps(_merge_hooks(cfg, events, timeout), indent=2, ensure_ascii=False) + "\n"
    return before, after.replace("\n", _newline(before or ""))


def _md_change(path: Path, block: str) -> tuple[str | None, str]:
    before = _read(path)
    text = before or ""
    nl = _newline(text)
    block = block.replace("\r\n", "\n").strip()  # the checkout itself may be CRLF
    wrapped = f"{BEGIN}\n{block}\n{END}\n".replace("\n", nl)
    n_begin, n_end = text.count(BEGIN), text.count(END)
    if n_begin == 0 and n_end == 0:
        return before, (text.rstrip("\r\n") + nl + nl if text.strip() else "") + wrapped
    if n_begin != 1 or n_end != 1 or text.index(BEGIN) > text.index(END):
        raise InstallError(f"{path} has a damaged beast-peer block; fix the markers by hand")
    head, rest = text.split(BEGIN, 1)
    tail = rest.split(END, 1)[1].lstrip("\r\n")
    return before, head + wrapped + tail


def _kiro_change() -> tuple[Path, str | None, str]:
    path = HOME / ".kiro" / "agents" / "beast-default.json"
    before = _read(path)
    if before is not None:
        try:
            current = json.loads(before)
        except json.JSONDecodeError:
            current = None
        if not isinstance(current, dict) or current.get("description") != KIRO_DESCRIPTION:
            raise InstallError(
                f"{path} exists and is not managed by this installer; not touching it"
            )
    agent = {
        "name": "beast-default",
        "description": KIRO_DESCRIPTION,
        "tools": ["*"],
        "allowedTools": [],
        "resources": ["file://~/.kiro/steering/**/*.md"],
        "useLegacyMcpJson": True,
        "hooks": {
            "agentSpawn": [{"command": _cmd("kiro-start"), "timeout_ms": 30000}],
            "userPromptSubmit": [{"command": _cmd("kiro-prompt"), "timeout_ms": 30000}],
        },
    }
    after = json.dumps(agent, indent=2) + "\n"
    return path, before, after.replace("\n", _newline(before or ""))


def plan(
    *, kiro: bool, kiro_hooks: bool = False, mid_task_only: bool = False
) -> list[tuple[Path, str | None, str]]:
    changes: list[tuple[Path, str | None, str]] = []
    # LF always: a CRLF checkout would otherwise install "#!/usr/bin/env python3\r".
    src = (_read(HERE / "beast_peer.py") or "").replace("\r\n", "\n")
    if BIN_MARKER not in src:
        raise InstallError("run this from a beast-harness checkout (beast_peer.py not found)")
    current_bin = _read(BIN)
    if current_bin is not None:
        if BIN_MARKER not in current_bin:
            raise InstallError(
                f"{BIN} exists and is not a beast-peer installed by this script; not touching it"
            )
    changes.append((BIN, current_bin, src))
    for path, events, timeout in (
        (
            HOME / ".claude" / "settings.json",
            {
                "SessionStart": _cmd("claude-start"),
                "UserPromptSubmit": _cmd("claude-prompt"),
            },
            30,
        ),
        (
            HOME / ".codex" / "hooks.json",
            {
                "SessionStart": _cmd("codex-start"),
                "UserPromptSubmit": _cmd("codex-prompt"),
            },
            30,
        ),
        (
            HOME / ".gemini" / "settings.json",
            {
                "SessionStart": _cmd("gemini-start"),
                "BeforeAgent": _cmd("gemini-prompt"),
            },
            30000,  # Gemini CLI hook timeouts are milliseconds
        ),
    ):
        changes.append((path, *_json_change(path, events, timeout)))
    if kiro:
        changes.append(_kiro_change())
    if kiro_hooks:
        changes.append(_kiro_hooks_change(mid_task_only=mid_task_only))
    block = _read(HERE / "beast-peers.md") or ""
    if not block.strip():
        raise InstallError("beast-peers.md not found next to this script")
    for md in (
        HOME / ".claude" / "CLAUDE.md",
        HOME / ".codex" / "AGENTS.md",
        HOME / ".gemini" / "GEMINI.md",
        HOME / ".kiro" / "steering" / "beast-harness.md",
    ):
        changes.append((md, *_md_change(md, block)))
    # Symlinked dotfiles can make two targets one file: write each real file once.
    seen: dict[Path, Path] = {}
    unique: list[tuple[Path, str | None, str]] = []
    for path, before, after in changes:
        real = path.resolve()
        if real in seen:
            if path.suffix != ".md":
                raise InstallError(f"{path} and {seen[real]} are the same file; not supported")
            continue  # the guidance block is already in that file's planned content
        seen[real] = path
        unique.append((path, before, after))
    return unique


def _unchanged(path: Path, before: str | None) -> bool:
    """Is the target still as planned? One planned as absent is never opened or followed."""
    return not os.path.lexists(path) if before is None else _read(path) == before


def _needs_exec_bit(path: Path) -> bool:
    """The helper runs on every prompt: repair a missing exec bit and any extra write bit."""
    return path == BIN and path.exists() and path.stat().st_mode & 0o7777 != 0o755


def _atomic_write(path: Path, before: str | None, text: str, mode: int | None) -> None:
    """Stage the new file, then check the target is still exactly as planned and swap.

    The last check and the swap are adjacent (no backup or temp-file work in between); a
    write racing that gap of microseconds is the remaining, documented limitation.
    An absent target is created exclusively at the planned path itself, so a file or a
    symlink that appears meanwhile is refused, never replaced or followed.
    """
    if before is not None and path.is_symlink():
        path = path.resolve()  # keep symlinked dotfiles linked
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        if before is None:  # planned as absent: only ever create, never replace
            os.chmod(tmp, mode if mode is not None else 0o600)  # settings can hold secrets
            try:
                os.link(tmp, path)  # exclusive create
            except FileExistsError as exc:
                raise InstallError(f"{path} appeared while installing; re-run") from exc
            os.unlink(tmp)
            return
        try:
            current = path.read_bytes()
        except FileNotFoundError as exc:
            raise InstallError(f"{path} disappeared while installing; re-run") from exc
        if current != before.encode("utf-8"):
            raise InstallError(f"{path} changed while installing; it was left as is, re-run")
        os.chmod(tmp, mode if mode is not None else path.stat().st_mode & 0o777)
        # Settings files can hold secrets: the backup is created exclusively and private.
        backup = path.with_name(f"{path.name}.bak-beast-peer-{STAMP}")
        bfd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(bfd, "wb") as fh:
            fh.write(current)
        if path.read_bytes() != current:  # last look, immediately before the swap
            raise InstallError(f"{path} changed while installing; it was left as is, re-run")
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _kiro_default_agent() -> tuple[bool, str]:
    proc = subprocess.run(
        ["kiro-cli", "settings", "chat.defaultAgent"], capture_output=True, text=True, timeout=30
    )
    # kiro-cli 3.x reports an unset setting as exit 1 with exactly this message; any
    # other failure (permissions, a broken install) must not look like "unset".
    if proc.returncode == 1 and re.fullmatch(
        r"[Ee]rror: No value associated with chat\.defaultAgent", proc.stderr.strip()
    ):
        return True, ""
    value = proc.stdout.strip().strip('"')
    return proc.returncode == 0 and bool(value), value  # empty success is indeterminate


def main() -> int:
    parser = argparse.ArgumentParser(description=DESCRIPTION)
    parser.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
    parser.add_argument("--kiro", action="store_true", help="also install the Kiro CLI agent hooks")
    parser.add_argument(
        "--kiro-hooks",
        action="store_true",
        help="also install ~/.kiro/hooks/beast-doorbells.json (Kiro mid-task doorbells)",
    )
    parser.add_argument(
        "--kiro-hooks-mid-task-only",
        action="store_true",
        help="with --kiro-hooks, write only PostToolUse (use when every Kiro session is a "
        "Kiro CLI session on beast-default, so start/prompt doorbells are not doubled)",
    )
    args = parser.parse_args()
    if args.kiro_hooks_mid_task_only and not args.kiro_hooks:
        parser.error("--kiro-hooks-mid-task-only requires --kiro-hooks")
    try:
        # validates everything before any write
        changes = plan(
            kiro=args.kiro,
            kiro_hooks=args.kiro_hooks,
            mid_task_only=args.kiro_hooks_mid_task_only,
        )
    except (InstallError, OSError) as exc:
        print(f"install_agent_hooks: {exc}")
        return 2
    for path, before, after in changes:
        if before is None:
            state = "create"
        else:
            state = "update" if before != after or _needs_exec_bit(path) else "unchanged"
        print(f"{state:>9}  {path}")
    if args.kiro and args.kiro_hooks and not args.kiro_hooks_mid_task_only:
        print(
            "note: Kiro CLI sessions on beast-default get start/prompt doorbells from both "
            "files; pass --kiro-hooks-mid-task-only if you never use the Kiro IDE."
        )
    if args.kiro:
        print(f"{'set':>9}  kiro-cli settings chat.defaultAgent beast-default (if unset)")
    if not args.apply:
        print("\nDry run. Re-run with --apply to make these changes (backups are written first).")
        return 0
    pending = [(p, b, a) for p, b, a in changes if b != a or _needs_exec_bit(p)]
    try:
        for path, before, _after in pending:  # nothing changed since planning?
            if not _unchanged(path, before):
                raise InstallError(f"{path} changed while planning; nothing written, re-run")
        for path, before, after in pending:
            _atomic_write(path, before, after, 0o755 if path == BIN else None)
    except (InstallError, OSError) as exc:
        print(f"install_agent_hooks: {exc} (files replaced before this point have backups)")
        return 2
    if args.kiro:
        try:
            ok, current = _kiro_default_agent()
            if not ok:
                print("kiro-cli could not read chat.defaultAgent; set it by hand.")
                return 1
            if current in {"", "kiro_default"}:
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
