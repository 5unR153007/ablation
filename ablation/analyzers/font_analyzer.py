"""Reverse-engineer OpenFont containers and CSS webfont manifests.

Supports TTF, OTF, WOFF, and WOFF2 through fontTools. WOFF2 decoding also
requires Brotli; install both with ``ablation-tool[font]``. No font or URL is
executed or fetched.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import unquote, urlsplit

_FONT_SUFFIXES = frozenset({".ttf", ".otf", ".woff", ".woff2"})
_FONT_FACE_RE = re.compile(r"@font-face\s*\{(.*?)\}", re.DOTALL | re.IGNORECASE)
_DECLARATION_RE = re.compile(r"([\w-]+)\s*:\s*([^;]+)")
_URL_RE = re.compile(r"url\(\s*['\"]?([^)'\"]+)", re.IGNORECASE)
_RANGE_RE = re.compile(
    r"U\+([0-9a-fA-F?]+)(?:-([0-9a-fA-F]+))?", re.IGNORECASE
)
_FILENAME_RE = re.compile(
    r"^(?P<family>.+)-(?P<style>normal|italic|oblique)-U\+"
    r"(?P<start>[0-9a-fA-F]+)-(?P<end>[0-9a-fA-F]+)\.woff2$",
    re.IGNORECASE,
)
_NAME_IDS = {
    0: "copyright",
    1: "family",
    2: "subfamily",
    3: "unique_id",
    4: "full_name",
    5: "version",
    6: "postscript_name",
    8: "manufacturer",
    9: "designer",
    10: "description",
    11: "vendor_url",
    12: "designer_url",
    13: "license",
    14: "license_url",
    16: "preferred_family",
    17: "preferred_subfamily",
    25: "variations_postscript_prefix",
}


@dataclass
class FontIssue:
    severity: str
    code: str
    path: str
    detail: str
    affected: int = 1
    examples: list[str] = field(default_factory=list)


@dataclass
class CssFace:
    index: int
    family: str
    style: str
    weight: str
    unicode_ranges: list[str]
    source: str
    request: dict = field(default_factory=dict)
    local_path: str = ""


@dataclass
class FontRecord:
    path: str
    size: int
    sha256: str
    container: str
    outline: str
    family: str
    style: str
    names: dict[str, str]
    tables: list[str]
    glyph_count: int
    codepoints: list[int]
    unicode_ranges: list[str]
    axes: list[dict]
    instances: list[dict]
    features: dict[str, dict[str, dict]]
    metrics: dict
    warnings: list[str] = field(default_factory=list)
    error: str = ""
    css_face: Optional[int] = None

    @property
    def unicode_count(self) -> int:
        return len(self.codepoints)


@dataclass
class FontAnalysis:
    root: str
    fonts: list[FontRecord]
    css_faces: list[CssFace]
    issues: list[FontIssue]
    font_files: int = 0

    def summary(self) -> dict:
        parsed = [font for font in self.fonts if not font.error]
        hashes = Counter(font.sha256 for font in parsed)
        parse_errors = sum(issue.code == "FONT_PARSE_ERROR" for issue in self.issues)
        return {
            "font_files": self.font_files or len(self.fonts),
            "parsed_fonts": len(parsed),
            "parse_errors": parse_errors,
            "css_faces": len(self.css_faces),
            "matched_css_faces": sum(bool(face.local_path) for face in self.css_faces),
            "families": sorted({font.family for font in parsed}),
            "styles": sorted({font.style for font in parsed}),
            "glyph_entries": sum(font.glyph_count for font in parsed),
            "unique_glyph_names": len({
                glyph for font in parsed for glyph in font.metrics.get("glyph_names", [])
            }),
            "unicode_mappings": sum(font.unicode_count for font in parsed),
            "empty_subsets": sum(font.unicode_count == 0 for font in parsed),
            "unique_codepoints": len({
                codepoint for font in parsed for codepoint in font.codepoints
            }),
            "variable_fonts": sum(bool(font.axes) for font in parsed),
            "containers": dict(sorted(Counter(
                font.container for font in parsed
            ).items())),
            "duplicate_groups": sum(count > 1 for count in hashes.values()),
            "issues": dict(sorted(Counter(
                issue.severity for issue in self.issues
            ).items())),
        }

    def family_summaries(self) -> list[dict]:
        groups: dict[tuple[str, str], list[FontRecord]] = defaultdict(list)
        for font in self.fonts:
            if not font.error:
                groups[(font.family, font.style)].append(font)
        summaries = []
        for (family, style), fonts in sorted(groups.items()):
            axes = {}
            for font in fonts:
                for axis in font.axes:
                    axes.setdefault(axis["tag"], axis)
            features: dict[str, dict[str, set[str]]] = {
                "GSUB": defaultdict(set),
                "GPOS": defaultdict(set),
            }
            feature_names = {}
            for font in fonts:
                for table, records in font.features.items():
                    for tag, record in records.items():
                        features[table][tag].update(record.get("lookup_types", []))
                        if record.get("name"):
                            feature_names.setdefault(tag, record["name"])
            instances = {}
            for font in fonts:
                for instance in font.instances:
                    instances.setdefault(instance["name"], instance["coordinates"])
            summaries.append({
                "family": family,
                "style": style,
                "fonts": len(fonts),
                "glyph_entries": sum(font.glyph_count for font in fonts),
                "unique_codepoints": len({
                    codepoint for font in fonts for codepoint in font.codepoints
                }),
                "tables": sorted({table for font in fonts for table in font.tables}),
                "axes": sorted(axes.values(), key=lambda axis: axis["tag"]),
                "instances": [
                    {"name": name, "coordinates": coordinates}
                    for name, coordinates in sorted(instances.items())
                ],
                "features": {
                    table: [
                        {
                            "tag": tag,
                            "name": feature_names.get(tag, ""),
                            "lookup_types": sorted(lookup_types),
                        }
                        for tag, lookup_types in sorted(records.items())
                    ]
                    for table, records in features.items()
                },
            })
        return summaries


def _fonttools():
    try:
        from fontTools.ttLib import TTFont
    except ImportError as error:
        raise RuntimeError(
            "font analysis requires fontTools and Brotli; install ablation-tool[font]"
        ) from error
    return TTFont


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _format_range(start: int, end: int) -> str:
    if start == end:
        return f"U+{start:04X}"
    return f"U+{start:04X}-{end:04X}"


def _codepoint_ranges(codepoints: Iterable[int]) -> list[str]:
    values = sorted(set(codepoints))
    if not values:
        return []
    ranges = []
    start = previous = values[0]
    for value in values[1:]:
        if value != previous + 1:
            ranges.append(_format_range(start, previous))
            start = value
        previous = value
    ranges.append(_format_range(start, previous))
    return ranges


def _parse_unicode_ranges(value: str) -> list[tuple[int, int]]:
    ranges = []
    for match in _RANGE_RE.finditer(value):
        first, last = match.groups()
        if "?" in first:
            start = int(first.replace("?", "0"), 16)
            end = int(first.replace("?", "F"), 16)
        else:
            start = int(first, 16)
            end = int(last, 16) if last else start
        ranges.append((start, end))
    return ranges


def _decode_request(url: str) -> dict:
    query = urlsplit(url).query
    if not query:
        return {}
    token = unquote(query)
    token += "=" * (-len(token) % 4)
    try:
        decoded = base64.b64decode(token, validate=True).decode("utf-8")
        value = json.loads(decoded)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def parse_css(path: str | Path) -> list[CssFace]:
    css_path = Path(path)
    text = css_path.read_text(encoding="utf-8", errors="replace")
    faces = []
    for index, match in enumerate(_FONT_FACE_RE.finditer(text)):
        declarations = {
            key.lower(): value.strip()
            for key, value in _DECLARATION_RE.findall(match.group(1))
        }
        source_match = _URL_RE.search(declarations.get("src", ""))
        source = source_match.group(1).strip() if source_match else ""
        ranges = _parse_unicode_ranges(declarations.get("unicode-range", ""))
        faces.append(CssFace(
            index=index,
            family=declarations.get("font-family", "").strip("'\""),
            style=declarations.get("font-style", "normal"),
            weight=declarations.get("font-weight", "400"),
            unicode_ranges=[_format_range(start, end) for start, end in ranges],
            source=source,
            request=_decode_request(source),
        ))
    return faces


def _name(font, name_id: int) -> str:
    if "name" not in font:
        return ""
    value = font["name"].getDebugName(name_id)
    return str(value) if value is not None else ""


def _feature_name(font, feature) -> str:
    params = getattr(feature, "FeatureParams", None)
    if params is None:
        return ""
    for attribute in ("UILabelNameID", "UINameID"):
        name_id = getattr(params, attribute, 0)
        if name_id:
            name = _name(font, name_id)
            if name:
                return name
    return ""


def _substitutions(lookup) -> tuple[dict[str, object], list[dict]]:
    substitutions: dict[str, object] = {}
    ligatures = []
    for subtable in getattr(lookup, "SubTable", []):
        mapping = getattr(subtable, "mapping", None)
        if mapping:
            for source, target in mapping.items():
                substitutions[source] = target
        alternates = getattr(subtable, "alternates", None)
        if alternates:
            for source, target in alternates.items():
                substitutions[source] = target
        for first, records in getattr(subtable, "ligatures", {}).items():
            for record in records:
                ligatures.append({
                    "components": [first, *record.Component],
                    "result": record.LigGlyph,
                })
        coverage = getattr(subtable, "Coverage", None)
        if coverage is not None:
            glyphs = coverage.glyphs
            for first, records in zip(glyphs, getattr(subtable, "LigatureSet", [])):
                for record in getattr(records, "Ligature", []):
                    ligatures.append({
                        "components": [first, *record.Component],
                        "result": record.LigGlyph,
                    })
    return substitutions, ligatures


def _features(font, tag: str) -> dict[str, dict]:
    if tag not in font:
        return {}
    table = font[tag].table
    if table.FeatureList is None:
        return {}
    lookups = table.LookupList.Lookup if table.LookupList is not None else []
    features: dict[str, dict] = {}
    for record in table.FeatureList.FeatureRecord:
        feature = record.Feature
        entry = features.setdefault(record.FeatureTag, {
            "name": _feature_name(font, feature),
            "lookup_types": set(),
            "substitutions": {},
            "ligatures": [],
            "_visited": set(),
            "_ligatures": set(),
        })
        if not entry["name"]:
            entry["name"] = _feature_name(font, feature)

        def visit_lookup(lookup_index: int) -> None:
            if lookup_index in entry["_visited"] or lookup_index >= len(lookups):
                return
            entry["_visited"].add(lookup_index)
            lookup = lookups[lookup_index]
            entry["lookup_types"].add(lookup.LookupType)
            substitutions, ligatures = _substitutions(lookup)
            entry["substitutions"].update(substitutions)
            for ligature in ligatures:
                key = (tuple(ligature["components"]), ligature["result"])
                if key not in entry["_ligatures"]:
                    entry["_ligatures"].add(key)
                    entry["ligatures"].append(ligature)
            for subtable in getattr(lookup, "SubTable", []):
                records = list(getattr(subtable, "SubstLookupRecord", []))
                for container_name, rule_name in (
                    ("ChainSubRuleSet", "ChainSubRule"),
                    ("ChainSubClassSet", "ChainSubClassRule"),
                    ("SubRuleSet", "SubRule"),
                    ("SubClassSet", "SubClassRule"),
                ):
                    for container in getattr(subtable, container_name, []) or []:
                        for rule in getattr(container, rule_name, []):
                            records.extend(getattr(rule, "SubstLookupRecord", []))
                for linked in records:
                    visit_lookup(linked.LookupListIndex)

        for lookup_index in feature.LookupListIndex:
            visit_lookup(lookup_index)
    for entry in features.values():
        entry["lookup_types"] = sorted(entry["lookup_types"])
        entry["substitution_count"] = len(entry["substitutions"])
        entry["ligature_count"] = len(entry["ligatures"])
        del entry["_visited"]
        del entry["_ligatures"]
    return features


def _font_record(path: Path, relative: str, TTFont) -> FontRecord:
    font = TTFont(path, lazy=False, recalcBBoxes=False, recalcTimestamp=False)
    try:
        names = {
            label: _name(font, name_id)
            for name_id, label in _NAME_IDS.items()
            if _name(font, name_id)
        }
        axes = []
        instances = []
        if "fvar" in font:
            for axis in font["fvar"].axes:
                axes.append({
                    "tag": axis.axisTag,
                    "name": _name(font, axis.axisNameID),
                    "minimum": axis.minValue,
                    "default": axis.defaultValue,
                    "maximum": axis.maxValue,
                })
            for instance in font["fvar"].instances:
                instances.append({
                    "name": _name(font, instance.subfamilyNameID),
                    "coordinates": dict(instance.coordinates),
                })
        cmap = font.getBestCmap() or {}
        hmtx = font["hmtx"].metrics if "hmtx" in font else {}
        advances = [advance for advance, _lsb in hmtx.values()]
        advance_counts = Counter(advances)
        warnings = [
            f"{label} contains control characters: {value!r}"
            for label, value in names.items()
            if any(ord(character) < 32 or ord(character) == 127 for character in value)
        ]
        metrics = {
            "glyph_names": font.getGlyphOrder(),
            "units_per_em": font["head"].unitsPerEm if "head" in font else 0,
            "ascent": font["hhea"].ascent if "hhea" in font else 0,
            "descent": font["hhea"].descent if "hhea" in font else 0,
            "line_gap": font["hhea"].lineGap if "hhea" in font else 0,
            "advance_min": min(advances) if advances else 0,
            "advance_max": max(advances) if advances else 0,
            "advance_unique": len(advance_counts),
            "advance_most_common": advance_counts.most_common(1)[0][0] if advances else 0,
        }
        match = _FILENAME_RE.match(path.name)
        family = match.group("family") if match else names.get("preferred_family", names.get("family", ""))
        style = match.group("style").lower() if match else names.get("subfamily", "")
        return FontRecord(
            path=relative,
            size=path.stat().st_size,
            sha256=_sha256(path),
            container=(font.flavor or "sfnt").lower(),
            outline="glyf" if "glyf" in font else "CFF2" if "CFF2" in font else "CFF" if "CFF " in font else "unknown",
            family=family,
            style=style,
            names=names,
            tables=sorted(tag for tag in font.keys() if tag != "GlyphOrder"),
            glyph_count=len(font.getGlyphOrder()),
            codepoints=sorted(cmap),
            unicode_ranges=_codepoint_ranges(cmap),
            axes=axes,
            instances=instances,
            features={tag: _features(font, tag) for tag in ("GSUB", "GPOS")},
            metrics=metrics,
            warnings=warnings,
        )
    finally:
        font.close()


def _font_paths(root: Path) -> tuple[Path, list[Path]]:
    root = root.resolve(strict=True)
    if root.is_file():
        return root.parent, [root]
    paths = []
    for base, directories, filenames in os.walk(root, followlinks=False):
        directories.sort()
        for name in sorted(filenames):
            path = Path(base, name)
            if path.suffix.lower() in _FONT_SUFFIXES and not path.is_symlink():
                paths.append(path)
    return root, sorted(paths)


def _face_key(face: CssFace) -> Optional[tuple[str, str, int, int]]:
    if len(face.unicode_ranges) != 1:
        return None
    start, end = _parse_unicode_ranges(face.unicode_ranges[0])[0]
    return face.family, face.style, start, end


def _match_css(fonts: list[FontRecord], faces: list[CssFace], root: Path) -> None:
    by_name = {Path(font.path).name: font for font in fonts}
    by_key = {}
    for font in fonts:
        match = _FILENAME_RE.match(Path(font.path).name)
        if match:
            by_key[(
                match.group("family"), match.group("style").lower(),
                int(match.group("start"), 16), int(match.group("end"), 16),
            )] = font
    for face in faces:
        font = by_name.get(Path(unquote(urlsplit(face.source).path)).name)
        if font is None:
            font = by_key.get(_face_key(face))
        if font is None or font.css_face is not None:
            continue
        font.css_face = face.index
        font.family = face.family
        font.style = face.style
        face.local_path = font.path


def _weight_range(value: str) -> Optional[tuple[float, float]]:
    try:
        numbers = [float(part) for part in value.split()]
    except ValueError:
        return None
    if len(numbers) == 1:
        return numbers[0], numbers[0]
    if len(numbers) == 2:
        return numbers[0], numbers[1]
    return None


def _cross_checks(analysis: FontAnalysis) -> None:
    issues = analysis.issues
    by_path = {font.path: font for font in analysis.fonts}
    weight_groups = defaultdict(list)
    for face in analysis.css_faces:
        if not face.local_path:
            issues.append(FontIssue(
                "ERROR", "CSS_FONT_MISSING", f"css-face[{face.index}]",
                f"No local font matches {face.family} {face.style} {face.unicode_ranges}",
            ))
            continue
        font = by_path[face.local_path]
        declared = _parse_unicode_ranges(" ".join(face.unicode_ranges))
        outside = [
            codepoint for codepoint in font.codepoints
            if not any(start <= codepoint <= end for start, end in declared)
        ] if declared else []
        if outside:
            issues.append(FontIssue(
                "WARNING", "CMAP_OUTSIDE_CSS_RANGE", font.path,
                f"{len(outside)} mappings lie outside the declared CSS range; "
                f"examples: {', '.join(f'U+{value:04X}' for value in outside[:8])}",
                affected=len(outside),
            ))
        weights = _weight_range(face.weight)
        for axis in font.axes:
            if axis["tag"] != "wght" or weights is None:
                continue
            if weights[0] > axis["minimum"] or weights[1] < axis["maximum"]:
                key = (
                    font.family, font.style, face.weight,
                    axis["minimum"], axis["maximum"],
                )
                weight_groups[key].append(font.path)
        css_version = str(face.request.get("version", ""))
        font_version = font.names.get("version", "")
        if css_version and font_version and css_version not in font_version:
            issues.append(FontIssue(
                "WARNING", "CSS_VERSION_MISMATCH", font.path,
                f"CSS request version {css_version!r} differs from {font_version!r}",
            ))
    for (family, style, weight, minimum, maximum), paths in sorted(weight_groups.items()):
        issues.append(FontIssue(
            "WARNING", "CSS_WEIGHT_AXIS_MISMATCH", f"{family}/{style}",
            f"CSS weight {weight} does not cover wght {minimum:g}..{maximum:g} "
            f"in {len(paths)} subsets",
            affected=len(paths), examples=paths[:4],
        ))
    for font in analysis.fonts:
        if analysis.css_faces and font.css_face is None and not font.error:
            issues.append(FontIssue(
                "WARNING", "FONT_NOT_IN_CSS", font.path,
                "Font is not referenced by a parsed @font-face declaration",
            ))
    name_groups = defaultdict(list)
    for font in analysis.fonts:
        if font.warnings:
            name_groups[(font.family, font.style)].append(font)
    for (family, style), fonts in sorted(name_groups.items()):
        issues.append(FontIssue(
            "WARNING", "NAME_CONTROL_CHARACTERS", f"{family}/{style}",
            f"{len(fonts)} fonts contain control characters in name records",
            affected=len(fonts), examples=fonts[0].warnings[:6],
        ))
    axis_groups = defaultdict(set)
    for font in analysis.fonts:
        signature = tuple(
            (axis["tag"], axis["minimum"], axis["default"], axis["maximum"])
            for axis in font.axes
        )
        axis_groups[(font.family, font.style)].add(signature)
    for (family, style), signatures in sorted(axis_groups.items()):
        if len(signatures) > 1:
            issues.append(FontIssue(
                "WARNING", "INCONSISTENT_AXES", f"{family}/{style}",
                f"Found {len(signatures)} distinct variable-axis configurations",
                affected=len(signatures),
            ))
    hash_groups = defaultdict(list)
    for font in analysis.fonts:
        if not font.error:
            hash_groups[font.sha256].append(font.path)
    for digest, paths in sorted(hash_groups.items()):
        if len(paths) > 1:
            issues.append(FontIssue(
                "INFO", "DUPLICATE_FONT_CONTENT", digest,
                "Identical font payloads", affected=len(paths), examples=paths[:8],
            ))


def _analyze_zip(path: Path) -> FontAnalysis:
    import shutil
    import tempfile
    import zipfile
    from pathlib import PurePosixPath

    with tempfile.TemporaryDirectory(prefix="ablation-fonts-") as temporary:
        root = Path(temporary)
        total = 0
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if len(members) > 10_000:
                raise ValueError("font archive exceeds 10000 members")
            for info in members:
                member = PurePosixPath(info.filename)
                if (
                    info.is_dir()
                    or member.suffix.lower() not in _FONT_SUFFIXES | {".css"}
                ):
                    continue
                if member.is_absolute() or ".." in member.parts:
                    raise ValueError(f"unsafe archive member path: {info.filename!r}")
                if info.file_size > 64 * 1024 * 1024:
                    raise ValueError(f"font archive member too large: {info.filename}")
                total += info.file_size
                if total > 512 * 1024 * 1024:
                    raise ValueError("font archive is too large")
                target = root.joinpath(*member.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info) as source, target.open("wb") as destination:
                    shutil.copyfileobj(source, destination)
        analysis = analyze_fonts(root)
        analysis.root = str(path)
        return analysis


def analyze_fonts(path: str | Path) -> FontAnalysis:
    requested = Path(path).resolve(strict=True)
    if requested.is_file() and requested.suffix.lower() == ".zip":
        return _analyze_zip(requested)
    root, paths = _font_paths(requested)
    if not paths:
        raise ValueError(f"no TTF, OTF, WOFF, or WOFF2 fonts found under {root}")
    TTFont = _fonttools()
    fonts = []
    issues = []
    for font_path in paths:
        relative = font_path.relative_to(root).as_posix()
        try:
            fonts.append(_font_record(font_path, relative, TTFont))
        except Exception as error:
            issues.append(FontIssue(
                "ERROR", "FONT_PARSE_ERROR", relative, str(error)
            ))
    css_faces = []
    for css_path in sorted(root.glob("*.css")):
        css_faces.extend(parse_css(css_path))
    analysis = FontAnalysis(str(root), fonts, css_faces, issues, len(paths))
    _match_css(fonts, css_faces, root)
    _cross_checks(analysis)
    return analysis


def analysis_to_dict(analysis: FontAnalysis) -> dict:
    fonts = []
    for font in analysis.fonts:
        record = asdict(font)
        record["unicode_count"] = font.unicode_count
        fonts.append(record)
    return {
        "root": analysis.root,
        "summary": analysis.summary(),
        "families": analysis.family_summaries(),
        "fonts": fonts,
        "css_faces": [asdict(face) for face in analysis.css_faces],
        "issues": [asdict(issue) for issue in analysis.issues],
    }


def _axis_text(axis: dict) -> str:
    return (
        f"{axis['tag']} ({axis.get('name') or 'unnamed'}): "
        f"{axis['minimum']:g}..{axis['maximum']:g}, default {axis['default']:g}"
    )


def _display_text(value: str) -> str:
    return "".join(
        f"\\x{ord(character):02x}"
        if ord(character) < 32 or ord(character) == 127 else character
        for character in value
    )


def markdown_report(analysis: FontAnalysis) -> str:
    summary = analysis.summary()
    lines = [
        "# Font reverse-engineering report",
        "",
        f"- Root: `{analysis.root}`",
        f"- Fonts parsed: {summary['parsed_fonts']}/{summary['font_files']}",
        f"- CSS faces matched: {summary['matched_css_faces']}/{summary['css_faces']}",
        f"- Variable fonts: {summary['variable_fonts']}; empty subsets: {summary['empty_subsets']}",
        f"- Unicode mappings / unique codepoints: {summary['unicode_mappings']} / {summary['unique_codepoints']}",
        f"- Glyph entries / unique glyph names: {summary['glyph_entries']} / {summary['unique_glyph_names']}",
        f"- Issues: {summary['issues']}",
        "",
        "## Families",
        "",
    ]
    for family in analysis.family_summaries():
        lines.extend([
            f"### {family['family']} {family['style']}",
            "",
            f"- Subsets: {family['fonts']}; unique codepoints: {family['unique_codepoints']}; glyph entries: {family['glyph_entries']}",
            f"- Tables: {', '.join(family['tables'])}",
        ])
        if family["axes"]:
            lines.append("- Axes: " + "; ".join(_axis_text(axis) for axis in family["axes"]))
        for table in ("GSUB", "GPOS"):
            features = family["features"][table]
            if features:
                text = ", ".join(
                    f"{feature['tag']} ({feature['name']})" if feature["name"] else feature["tag"]
                    for feature in features
                )
                lines.append(f"- {table}: {text}")
        if family["instances"]:
            lines.append("- Named instances: " + ", ".join(
                _display_text(instance["name"]) or "<unnamed>"
                for instance in family["instances"]
            ))
        lines.append("")
    lines.extend(["## Issues", ""])
    if not analysis.issues:
        lines.append("No structural issues detected.")
    for issue in analysis.issues:
        lines.append(f"- **{issue.severity} {issue.code}** `{issue.path}`: {issue.detail}")
        for example in issue.examples:
            lines.append(f"  - `{example}`")
    lines.extend(["", "## Largest subsets", ""])
    lines.extend([
        "| Font | Glyphs | Mappings | Actual ranges |",
        "|---|---:|---:|---|",
    ])
    parsed = sorted(
        (font for font in analysis.fonts if not font.error),
        key=lambda font: font.unicode_count,
        reverse=True,
    )
    for font in parsed[:20]:
        ranges = ", ".join(font.unicode_ranges[:6])
        if len(font.unicode_ranges) > 6:
            ranges += ", …"
        lines.append(f"| `{font.path}` | {font.glyph_count} | {font.unicode_count} | {ranges} |")
    return "\n".join(lines) + "\n"


def _main(argv: Optional[Iterable[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Reverse-engineer OpenFont and webfont packages")
    parser.add_argument("path")
    parser.add_argument("--json", help="write complete machine-readable analysis")
    parser.add_argument("--markdown", help="write Markdown report")
    args = parser.parse_args(argv)
    analysis = analyze_fonts(args.path)
    report = markdown_report(analysis)
    if args.json:
        Path(args.json).write_text(
            json.dumps(analysis_to_dict(analysis), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    if args.markdown:
        Path(args.markdown).write_text(report, encoding="utf-8")
    print(report, end="")


if __name__ == "__main__":
    _main()
