# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import json
import hashlib
from pathlib import Path

import pytest

import floss.cli
import floss.main
import floss.cache
import floss.pipeline
import floss.render.json
from floss.cli import (
    EXTENSIONS_SHELLCODE_32,
    EXTENSIONS_SHELLCODE_64,
    WorkspaceLoadError,
)
from floss.results import Strings, Analysis, Metadata, ResultDocument
from floss.version import __version__
from floss.pipeline import Options, analyze, load_vw, resolve_format

# Minimal valid x86/x64 machine code (nop; nop; nop; ret) followed by a static string.
MINIMAL_SHELLCODE = b"\x90\x90\x90\xc3hello_shellcode_autodetect\x00"


def test_shellcode_extension_constants_include_leading_dot():
    assert floss.cli.EXTENSIONS_SHELLCODE_32 == (".sc32", ".raw32")
    assert floss.cli.EXTENSIONS_SHELLCODE_64 == (".sc64", ".raw64")
    assert floss.pipeline.EXTENSIONS_SHELLCODE_32 == EXTENSIONS_SHELLCODE_32
    assert floss.pipeline.EXTENSIONS_SHELLCODE_64 == EXTENSIONS_SHELLCODE_64
    assert all(ext.startswith(".") for ext in EXTENSIONS_SHELLCODE_32 + EXTENSIONS_SHELLCODE_64)


@pytest.mark.parametrize(
    "filename, expected_arch",
    [
        ("payload.sc32", "i386"),
        ("payload.raw32", "i386"),
        ("PAYLOAD.SC32", "i386"),
        ("payload.v1.raw32", "i386"),
        ("payload.sc64", "amd64"),
        ("payload.raw64", "amd64"),
        ("PAYLOAD.RAW64", "amd64"),
        ("payload.v1.sc64", "amd64"),
    ],
)
def test_load_vw_autodetects_shellcode_by_extension(tmp_path: Path, filename: str, expected_arch: str):
    sample = tmp_path / filename
    sample.write_bytes(MINIMAL_SHELLCODE)

    vw = load_vw(sample, "auto", [])
    assert vw.getMeta("Architecture") == expected_arch


@pytest.mark.parametrize("filename", ["payload.bin", "payloadsc32", "payload.sc32.bak", "payload.raw64.tmp"])
def test_load_vw_rejects_unrecognized_raw_extensions(tmp_path: Path, filename: str):
    sample = tmp_path / filename
    sample.write_bytes(MINIMAL_SHELLCODE)

    with pytest.raises(WorkspaceLoadError):
        load_vw(sample, "auto", [])


def test_load_vw_explicit_format_overrides_extension(tmp_path: Path):
    sample = tmp_path / "payload.sc32"
    sample.write_bytes(MINIMAL_SHELLCODE)

    vw = load_vw(sample, "sc64", [])
    assert vw.getMeta("Architecture") == "amd64"

    with pytest.raises(WorkspaceLoadError):
        load_vw(sample, "pe", [])


def test_resolve_format_preserves_content_detected_formats(tmp_path: Path):
    pe_like = tmp_path / "sample.sc32"
    pe_like.write_bytes(b"MZ" + b"\x00" * 64)
    assert resolve_format(pe_like, "auto") == "auto"

    elf_like = tmp_path / "sample.sc64"
    elf_like.write_bytes(b"\x7fELF" + b"\x00" * 64)
    assert resolve_format(elf_like, "auto") == "auto"

    doc = ResultDocument(
        metadata=Metadata(file_path="sample.exe", min_length=4),
        analysis=Analysis(enable_static_strings=False),
        strings=Strings(),
    )
    results_path = tmp_path / "results.sc32"
    results_path.write_text(floss.render.json.render(doc))
    assert resolve_format(results_path, "auto") == "auto"
    with pytest.raises(WorkspaceLoadError):
        load_vw(results_path, "auto", [])


def test_analyze_autodetected_shellcode_uses_distinct_cache_keys(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    sigs_dir = tmp_path / "sigs"
    sigs_dir.mkdir()

    sc32 = tmp_path / "payload.sc32"
    sc64 = tmp_path / "payload.sc64"
    sc32.write_bytes(MINIMAL_SHELLCODE)
    sc64.write_bytes(MINIMAL_SHELLCODE)

    sha256 = hashlib.sha256(MINIMAL_SHELLCODE).hexdigest()
    key_sc32 = floss.cache.compute_key(sha256, __version__, "sc32")
    key_sc64 = floss.cache.compute_key(sha256, __version__, "sc64")
    key_auto = floss.cache.compute_key(sha256, __version__, "auto")

    analyze(
        Options(
            sample=sc32,
            min_length=4,
            analysis=Analysis(),
            format="auto",
            signatures=sigs_dir,
            quiet=True,
            cache_dir=cache_dir,
        )
    )
    analyze(
        Options(
            sample=sc64,
            min_length=4,
            analysis=Analysis(),
            format="auto",
            signatures=sigs_dir,
            quiet=True,
            cache_dir=cache_dir,
        )
    )

    assert (cache_dir / f"{key_sc32}.json").is_file()
    assert (cache_dir / f"{key_sc64}.json").is_file()
    assert not (cache_dir / f"{key_auto}.json").exists()


@pytest.mark.parametrize("ext", [".sc32", ".raw32", ".sc64", ".raw64"])
def test_cli_autodetects_shellcode_extension_without_format_flag(capsys, tmp_path: Path, ext: str):
    sample = tmp_path / f"sample{ext}"
    sample.write_bytes(MINIMAL_SHELLCODE)

    assert floss.main.main([str(sample), "-q", "-j"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["analysis"]["enable_decoded_strings"] is True
    assert any(s["string"] == "hello_shellcode_autodetect" for s in doc["strings"]["static_strings"])
