"""Parse the DIRECTION_LOG.md markdown timeline into typed entries."""

from __future__ import annotations

import re
from pathlib import Path

from core.schemas import DirectionLogEntry, DirectionLogResponse

MAX_DIRECTION_LOG_BYTES = 512 * 1024
DEFAULT_TITLE = "Direction Log"
_EXPECTED_CELLS = 5
_CELL_SPLIT = re.compile(r"(?<!\\)\|")


def _split_row(line: str) -> list[str]:
    inner = line.strip()
    if inner.startswith("|"):
        inner = inner[1:]
    if inner.endswith("|") and not inner.endswith("\\|"):
        inner = inner[:-1]
    return [cell.strip().replace("\\|", "|") for cell in _CELL_SPLIT.split(inner)]


def _is_index(cell: str) -> bool:
    return cell.isdigit()


def load_direction_log(path: Path) -> DirectionLogResponse:
    """Parse the timeline table; raise ValueError when the file is oversized, undecodable, or malformed."""

    with path.open("rb") as handle:
        raw = handle.read(MAX_DIRECTION_LOG_BYTES + 1)
    if len(raw) > MAX_DIRECTION_LOG_BYTES:
        raise ValueError("direction log exceeds the size limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("direction log is not valid UTF-8") from exc

    title: str | None = None
    entries: list[DirectionLogEntry] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if title is None and line.startswith("# "):
            title = line[2:].strip() or None
            continue
        if not line.startswith("|"):
            continue
        cells = _split_row(line)
        if not cells or not _is_index(cells[0]):
            continue
        if len(cells) != _EXPECTED_CELLS:
            raise ValueError("direction log row has an unexpected cell count")
        entries.append(
            DirectionLogEntry(
                index=int(cells[0]),
                timestamp=cells[1],
                decision=cells[2],
                why=cells[3],
                outcome=cells[4],
            )
        )
    return DirectionLogResponse(title=title or DEFAULT_TITLE, entries=entries)
