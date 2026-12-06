"""Target files: txt, csv, yaml, json. Errors carry file name and line number."""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from shorsighted.models import RawInput
from shorsighted.sources.errors import SourceError
from shorsighted.targets.normalize import NormalizeError, normalize

FORMATS = ("txt", "csv", "yaml", "json")
_EXT = {
    ".txt": "txt",
    ".lst": "txt",
    ".list": "txt",
    ".csv": "csv",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
}
_INLINE_COMMENT = re.compile(r"\s+#.*$")


@dataclass
class ParseIssue:
    location: str
    message: str

    def __str__(self) -> str:
        return f"{self.location}: {self.message}"


@dataclass
class Parsed:
    inputs: list[RawInput] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)

    def extend(self, other: Parsed) -> None:
        self.inputs += other.inputs
        self.issues += other.issues


def read_text(path: Path) -> str:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise SourceError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SourceError(f"{path}: not valid UTF-8 ({exc})") from exc
    return clean_text(text)


def clean_text(text: str) -> str:
    """Strip a UTF-8 BOM and normalize CRLF/CR line endings."""
    return text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")


def detect_format(name: str, explicit: str | None = None) -> str:
    if explicit:
        if explicit not in FORMATS:
            raise SourceError(
                f"unknown --input-format {explicit!r} (expected {', '.join(FORMATS)})"
            )
        return explicit
    return _EXT.get(Path(name).suffix.lower(), "txt")


def _validate(item: RawInput, out: Parsed) -> None:
    try:
        normalize(item)
    except NormalizeError as exc:
        out.issues.append(ParseIssue(item.location, str(exc)))
        return
    out.inputs.append(item)


def parse_txt(text: str, origin: str, source: str = "file", **common: Any) -> Parsed:
    out = Parsed()
    for lineno, line in enumerate(clean_text(text).split("\n"), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        stripped = _INLINE_COMMENT.sub("", stripped).strip()
        for token in stripped.split():
            _validate(
                RawInput(value=token, source=source, location=f"{origin}:{lineno}", **common), out
            )
    return out


def _split_tags(value: str | None) -> list[str]:
    if not value:
        return []
    return [t for t in re.split(r"[;|,\s]+", value.strip()) if t]


def parse_csv(text: str, origin: str, source: str = "file") -> Parsed:
    out = Parsed()
    reader = csv.DictReader(io.StringIO(clean_text(text)))
    if reader.fieldnames is None:
        return out
    fields = {f.strip().lower(): f for f in reader.fieldnames if f}
    if "host" not in fields:
        raise SourceError(f"{origin}: CSV header must include a 'host' column")

    def col(row: dict[str, str | None], name: str) -> str | None:
        key = fields.get(name)
        val = row.get(key) if key else None
        return val.strip() if isinstance(val, str) and val.strip() else None

    for row in reader:
        lineno = reader.line_num
        loc = f"{origin}:{lineno}"
        host = col(row, "host")
        if host is None:
            if any((v or "").strip() for v in row.values() if isinstance(v, str)):
                out.issues.append(ParseIssue(loc, "missing host"))
            continue
        if host.startswith("#"):
            continue
        port_s = col(row, "port")
        try:
            port = int(port_s) if port_s else None
        except ValueError:
            out.issues.append(ParseIssue(loc, f"invalid port {port_s!r}"))
            continue
        _validate(
            RawInput(
                value=host,
                source=source,
                location=loc,
                port=port,
                sni=col(row, "sni"),
                tags=_split_tags(col(row, "tags")),
                owner=col(row, "owner"),
                protocol=col(row, "protocol"),
            ),
            out,
        )
    return out


def _item_to_raw(
    item: Any, loc: str, source: str, tags: Sequence[str], owner: str | None
) -> RawInput | ParseIssue:
    if isinstance(item, str):
        return RawInput(value=item, source=source, location=loc, tags=list(tags), owner=owner)
    if isinstance(item, dict):
        host = item.get("host") or item.get("url") or item.get("target")
        if not isinstance(host, str):
            return ParseIssue(loc, "target entry needs a 'host'")
        port = item.get("port")
        if port is not None and not isinstance(port, int):
            try:
                port = int(port)
            except (TypeError, ValueError):
                return ParseIssue(loc, f"invalid port {port!r}")
        item_tags = item.get("tags") or []
        if isinstance(item_tags, str):
            item_tags = _split_tags(item_tags)
        for key in ("sni", "owner", "protocol"):
            if item.get(key) is not None and not isinstance(item[key], str):
                return ParseIssue(loc, f"{key} must be a string, not {item[key]!r}")
        if not isinstance(item_tags, list):
            return ParseIssue(loc, f"tags must be a list or string, not {item_tags!r}")
        return RawInput(
            value=host,
            source=source,
            location=loc,
            port=port,
            sni=item.get("sni"),
            tags=[*tags, *map(str, item_tags)],
            owner=item.get("owner") or owner,
            protocol=item.get("protocol"),
        )
    return ParseIssue(loc, f"unsupported target entry {item!r}")


def parse_structured(
    data: Any,
    origin: str,
    base_dir: Path,
    source: str = "file",
    _including: frozenset[Path] = frozenset(),
) -> Parsed:
    """Parse YAML/JSON content: a list of targets, or a mapping with targets/groups.

    ``_including`` holds the files on the current ``file:`` include chain, so a
    group that includes itself (directly or through other files) is reported
    instead of recursing forever.
    """
    out = Parsed()
    if data is None:
        return out
    if isinstance(data, list):
        data = {"targets": data}
    if not isinstance(data, dict):
        raise SourceError(f"{origin}: expected a list of targets or a mapping")
    for idx, item in enumerate(data.get("targets") or [], start=1):
        res = _item_to_raw(item, f"{origin}:targets[{idx}]", source, [], None)
        if isinstance(res, ParseIssue):
            out.issues.append(res)
        else:
            _validate(res, out)
    groups = data.get("groups") or {}
    if not isinstance(groups, dict):
        raise SourceError(f"{origin}: 'groups' must be a mapping")
    for gname, group in groups.items():
        if not isinstance(group, dict):
            out.issues.append(ParseIssue(f"{origin}:groups.{gname}", "group must be a mapping"))
            continue
        gowner = group.get("owner")
        raw_tags = group.get("tags") or []
        if isinstance(raw_tags, str):
            raw_tags = _split_tags(raw_tags)
        if (gowner is not None and not isinstance(gowner, str)) or not isinstance(raw_tags, list):
            out.issues.append(
                ParseIssue(f"{origin}:groups.{gname}", "owner must be a string and tags a list")
            )
            continue
        gtags = [*(str(t) for t in raw_tags), f"group:{gname}"]
        for idx, item in enumerate(group.get("targets") or [], start=1):
            res = _item_to_raw(item, f"{origin}:groups.{gname}[{idx}]", source, gtags, gowner)
            if isinstance(res, ParseIssue):
                out.issues.append(res)
            else:
                _validate(res, out)
        if group.get("file"):
            sub = Path(str(group["file"]))
            if not sub.is_absolute():
                sub = base_dir / sub
            if sub.resolve() in _including:
                out.issues.append(
                    ParseIssue(f"{origin}:groups.{gname}", f"include cycle: {sub.name}")
                )
                continue
            out.extend(
                load_file(sub, source=source, tags=gtags, owner=gowner, _including=_including)
            )
    return out


def parse_text(
    text: str,
    fmt: str,
    origin: str,
    base_dir: Path,
    source: str = "file",
    _including: frozenset[Path] = frozenset(),
) -> Parsed:
    if fmt == "txt":
        return parse_txt(text, origin, source)
    if fmt == "csv":
        return parse_csv(text, origin, source)
    try:
        doc = json.loads(clean_text(text)) if fmt == "json" else yaml.safe_load(clean_text(text))
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise SourceError(f"{origin}: invalid {fmt.upper()}: {exc}") from exc
    return parse_structured(doc, origin, base_dir, source, _including)


def load_file(
    path: Path,
    fmt: str | None = None,
    source: str = "file",
    tags: Sequence[str] = (),
    owner: str | None = None,
    _including: frozenset[Path] = frozenset(),
) -> Parsed:
    parsed = parse_text(
        read_text(path),
        detect_format(path.name, fmt),
        path.name,
        path.parent,
        source,
        _including | {path.resolve()},
    )
    if tags or owner:
        for item in parsed.inputs:
            item.tags = list(dict.fromkeys([*tags, *item.tags]))
            item.owner = item.owner or owner
    return parsed
