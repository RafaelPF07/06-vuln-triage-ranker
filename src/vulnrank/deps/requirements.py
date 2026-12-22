"""requirements.txt parser. PLUMBING.

Handles: comments, blank lines, line continuations, `-r other.txt` includes (recursive, cycle-safe),
`-c constraints.txt` (ignored: constraints do not install anything), option lines (--hash,
--index-url, -e), environment markers, extras, and pip-compile "# via" annotations.

Only exact pins (`==` or `===`) produce a queryable version. Anything else is reported as a
warning because "requests>=2.0" does not tell us which version is installed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from vulnrank.models import Dependency, DepKind, normalise_name

_VIA_INLINE = re.compile(r"#\s*via\s+(?P<rest>.+)$")
_INCLUDE = re.compile(r"^(?:-r|--requirement)(?:\s+|=)?(?P<target>\S.*)$")


@dataclass(slots=True)
class RequirementsResult:
    dependencies: list[Dependency] = field(default_factory=list)
    unpinned: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _logical_lines(text: str) -> list[tuple[str, list[str]]]:
    """Join continuations and attach following '#   via' comment blocks to the line above.

    Returns [(requirement_line, via_list)].
    """
    out: list[tuple[str, list[str]]] = []
    buf = ""
    via_block: list[str] | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if buf:
            buf += " " + stripped.rstrip("\\").strip()
            if not stripped.endswith("\\"):
                out.append((buf, []))
                buf = ""
            continue
        if stripped.startswith("#"):
            body = stripped.lstrip("#").strip()
            if out and body.startswith("via"):
                rest = body[3:].strip()
                via_block = out[-1][1]
                if rest:
                    via_block.append(rest)
            elif out and via_block is not None and body and raw.startswith(("    #", "\t#")):
                via_block.append(body)
            else:
                via_block = None
            continue
        via_block = None
        if not stripped:
            continue
        m = _VIA_INLINE.search(stripped)
        inline_via = [m.group("rest").strip()] if m else []
        stripped = re.sub(r"\s+#.*$", "", stripped)
        if stripped.endswith("\\"):
            buf = stripped.rstrip("\\").strip()
            continue
        out.append((stripped, inline_via))
    if buf:
        out.append((buf, []))
    return out


def parse_requirements(path: Path, _seen: set[Path] | None = None) -> RequirementsResult:
    path = Path(path)
    seen = _seen if _seen is not None else set()
    resolved = path.resolve()
    result = RequirementsResult()
    if resolved in seen:
        return result
    seen.add(resolved)

    for line, via in _logical_lines(path.read_text(encoding="utf-8")):
        inc = _INCLUDE.match(line)
        if inc:
            sub = parse_requirements(path.parent / inc.group("target").strip(), seen)
            result.dependencies.extend(sub.dependencies)
            result.unpinned.extend(sub.unpinned)
            result.warnings.extend(sub.warnings)
            continue
        if line.startswith(("-c", "--constraint")):
            continue
        if line.startswith(("-e ", "--editable")):
            result.warnings.append(f"{path.name}: editable requirement skipped: {line}")
            continue
        if line.startswith("-"):
            continue  # --index-url, --hash on its own line, --find-links, ...
        # strip trailing per-requirement options such as --hash=sha256:...
        req_text = re.split(r"\s--?\w", line, maxsplit=1)[0].strip()
        try:
            req = Requirement(req_text)
        except InvalidRequirement:
            result.warnings.append(f"{path.name}: could not parse {line!r}")
            continue
        if req.url:
            result.warnings.append(f"{path.name}: URL requirement skipped: {req.name}")
            continue
        pins = [s for s in req.specifier if s.operator in ("==", "===") and "*" not in s.version]
        if len(pins) != 1:
            result.unpinned.append(normalise_name(req.name))
            continue
        kind = DepKind.UNKNOWN
        if via:
            joined = " ".join(via)
            kind = DepKind.DIRECT if re.search(r"(^|\s)-r\s", joined + " ") else DepKind.TRANSITIVE
        result.dependencies.append(
            Dependency(
                name=normalise_name(req.name),
                version=pins[0].version,
                kind=kind,
                depth=1 if kind is DepKind.DIRECT else 0,
                via=tuple(v for v in " ".join(via).replace(",", " ").split() if v not in ("-r",))
                if kind is DepKind.TRANSITIVE
                else (),
                source_file=str(path.name),
            )
        )
    if result.unpinned:
        result.warnings.append(
            f"{path.name}: {len(result.unpinned)} unpinned requirement(s) not audited: "
            + ", ".join(sorted(set(result.unpinned)))
        )
    return result
