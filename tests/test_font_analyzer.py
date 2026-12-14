import base64
import io
import json
import zipfile

import pytest

fontTools = pytest.importorskip("fontTools")
pytest.importorskip("brotli")

from fontTools.designspaceLib import AxisDescriptor
from fontTools.feaLib.builder import addOpenTypeFeatures
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen

from ablation.analyzers.font_analyzer import (
    analysis_to_dict,
    analyze_fonts,
    markdown_report,
    parse_css,
)


def _font_bytes():
    glyphs = [".notdef", "space", "A", "a", "f", "i", "f_i"]
    builder = FontBuilder(1000, isTTF=True)
    builder.setupGlyphOrder(glyphs)
    builder.setupCharacterMap({32: "space", 65: "A", 97: "a", 102: "f", 105: "i"})
    drawings = {}
    for name in glyphs:
        pen = TTGlyphPen(None)
        pen.moveTo((10, 10))
        pen.lineTo((20, 10))
        pen.lineTo((20, 20))
        pen.closePath()
        drawings[name] = pen.glyph()
    builder.setupGlyf(drawings)
    builder.setupHorizontalMetrics({name: (600, 10) for name in glyphs})
    builder.setupHorizontalHeader(ascent=800, descent=-200)
    builder.setupNameTable({
        "familyName": "Test\x7fFamily",
        "styleName": "Regular",
        "uniqueFontIdentifier": "ablation-test",
        "fullName": "Ablation Test",
        "psName": "AblationTest",
        "version": "Version 3.000",
    })
    builder.setupOS2()
    builder.setupPost()
    builder.setupMaxp()
    axis = AxisDescriptor()
    axis.tag = "wght"
    axis.name = "Weight"
    axis.minimum = 1
    axis.default = 400
    axis.maximum = 1000
    builder.setupFvar([axis], [])
    addOpenTypeFeatures(builder.font, io.StringIO(
        "feature liga { sub f i by f_i; } liga;\n"
        "feature dlig { sub f' i by f_i; } dlig;\n"
        "feature ss02 { sub a by A; } ss02;\n"
    ))
    stream = io.BytesIO()
    builder.font.flavor = "woff2"
    builder.font.save(stream)
    return stream.getvalue()


def _write_package(root):
    payload = base64.b64encode(json.dumps({
        "version": "3.000",
        "font_family": "MonoLisaCode",
        "style": "normal",
        "format": "woff2",
        "unicodeRange": "U+0020-007F",
    }).encode()).decode()
    (root / "MonoLisaCode-normal-U+0020-007F.woff2").write_bytes(_font_bytes())
    (root / "fonts.css").write_text(
        "@font-face {\n"
        f"  src: url(https://example.invalid/font?{payload}) format('woff2');\n"
        "  font-family: MonoLisaCode;\n"
        "  font-style: normal;\n"
        "  font-weight: 1 900;\n"
        "  unicode-range: U+0020-007F;\n"
        "}\n"
    )


def test_font_package_analysis(tmp_path):
    _write_package(tmp_path)
    analysis = analyze_fonts(tmp_path)
    result = analysis_to_dict(analysis)

    assert result["summary"]["parsed_fonts"] == 1
    assert result["summary"]["matched_css_faces"] == 1
    assert result["summary"]["variable_fonts"] == 1
    font = result["fonts"][0]
    assert font["container"] == "woff2"
    assert font["unicode_count"] == 5
    assert font["axes"][0]["tag"] == "wght"
    assert font["features"]["GSUB"]["liga"]["ligatures"] == [{
        "components": ["f", "i"],
        "result": "f_i",
    }]
    assert font["features"]["GSUB"]["dlig"]["substitutions"] == {"f": "f_i"}
    assert font["features"]["GSUB"]["ss02"]["substitutions"] == {"a": "A"}
    assert analysis.css_faces[0].request["version"] == "3.000"
    assert {issue.code for issue in analysis.issues} == {
        "CSS_WEIGHT_AXIS_MISMATCH",
        "NAME_CONTROL_CHARACTERS",
    }
    report = markdown_report(analysis)
    assert "Font reverse-engineering report" in report
    assert "MonoLisaCode normal" in report


def test_css_parser_supports_wildcards_and_single_codepoints(tmp_path):
    path = tmp_path / "fonts.css"
    path.write_text(
        "@font-face {font-family: Test; src: url(test.woff2); "
        "unicode-range: U+0041, U+4??;}"
    )
    faces = parse_css(path)
    assert faces[0].unicode_ranges == ["U+0041", "U+0400-04FF"]


def test_zip_font_analysis(tmp_path):
    path = tmp_path / "fonts.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("ttf/Trial.woff2", _font_bytes())
    result = analysis_to_dict(analyze_fonts(path))
    assert result["root"] == str(path)
    assert result["summary"]["parsed_fonts"] == 1
    assert result["fonts"][0]["path"] == "ttf/Trial.woff2"


def test_parse_error_is_reported(tmp_path):
    (tmp_path / "broken.ttf").write_bytes(b"not a font")
    result = analysis_to_dict(analyze_fonts(tmp_path))
    assert result["summary"]["font_files"] == 1
    assert result["summary"]["parsed_fonts"] == 0
    assert result["summary"]["parse_errors"] == 1
    assert result["issues"][0]["code"] == "FONT_PARSE_ERROR"
