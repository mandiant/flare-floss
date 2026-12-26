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

"""Regression tests for stackstring extraction and tightloop interaction (#688)."""

from pathlib import Path

import floss.pipeline
from floss.results import Analysis

# 32-bit x86 shellcode with:
#   - stackstring "HelloWorld" followed by a direct call to local helper (at +0x54)
#   - stackstring "IndirectCall" followed by an indirect `call eax` with eax == 0
#   - a memory-writing XOR tight loop (not decoding a tightstring) at +0x42..+0x4f
#
# Regression for #688: the tight loop must not suppress regular stackstrings when
# tightstring extraction finds nothing, and apicall contexts must record the call-site
# VA rather than the callee VA (or 0x0 for unresolved indirect calls).
SHELLCODE_STACKSTRINGS_AND_TIGHTLOOP = bytes(
    [
        # 0x00: push ebp; mov ebp, esp; sub esp, 0x30
        0x55,
        0x89,
        0xE5,
        0x83,
        0xEC,
        0x30,
        # 0x06: mov dword [ebp-0x20], "Hell"; [ebp-0x1c], "oWor"; [ebp-0x18], "ld\0\0"
        0xC7,
        0x45,
        0xE0,
        0x48,
        0x65,
        0x6C,
        0x6C,
        0xC7,
        0x45,
        0xE4,
        0x6F,
        0x57,
        0x6F,
        0x72,
        0xC7,
        0x45,
        0xE8,
        0x6C,
        0x64,
        0x00,
        0x00,
        # 0x1b: call +0x34 (target = 0x54)
        0xE8,
        0x34,
        0x00,
        0x00,
        0x00,
        # 0x20: mov dword [ebp-0x10], "Indi"; [ebp-0x0c], "rect"; [ebp-0x08], "Call"; [ebp-0x04], 0
        0xC7,
        0x45,
        0xF0,
        0x49,
        0x6E,
        0x64,
        0x69,
        0xC7,
        0x45,
        0xF4,
        0x72,
        0x65,
        0x63,
        0x74,
        0xC7,
        0x45,
        0xF8,
        0x43,
        0x61,
        0x6C,
        0x6C,
        0xC7,
        0x45,
        0xFC,
        0x00,
        0x00,
        0x00,
        0x00,
        # 0x3c: xor eax, eax; call eax (unresolved indirect call at +0x3e)
        0x31,
        0xC0,
        0xFF,
        0xD0,
        # 0x40: xor ecx, ecx
        0x31,
        0xC9,
        # 0x42: tightloop: mov al, [edi+ecx]; xor al, 0x11; mov [edi+ecx], al; inc ecx; cmp ecx, 0x20; jb 0x42
        0x8A,
        0x04,
        0x0F,
        0x34,
        0x11,
        0x88,
        0x04,
        0x0F,
        0x41,
        0x83,
        0xF9,
        0x20,
        0x72,
        0xF2,
        # 0x50: mov esp, ebp; pop ebp; ret
        0x89,
        0xEC,
        0x5D,
        0xC3,
        # 0x54: helper: ret
        0xC3,
    ]
)

DATA_DIR = Path(__file__).parent / "data" / "src"


def _stack_and_tight_only() -> Analysis:
    return Analysis(
        enable_static_strings=False,
        enable_stack_strings=True,
        enable_tight_strings=True,
        enable_decoded_strings=False,
        enable_language_strings=False,
    )


def test_shellcode_stackstrings_with_false_positive_tightloop(tmp_path):
    """stackstrings are still recovered when a function has a tight loop that yields no tightstrings,
    and recorded program counters point at the call site rather than the callee or 0x0."""
    sc_path = tmp_path / "sc.bin"
    sc_path.write_bytes(SHELLCODE_STACKSTRINGS_AND_TIGHTLOOP)
    sig_dir = tmp_path / "sigs"
    sig_dir.mkdir()

    results = floss.pipeline.analyze(
        floss.pipeline.Options(
            sample=sc_path,
            format="sc32",
            min_length=5,
            signatures=sig_dir,
            analysis=_stack_and_tight_only(),
        )
    )

    assert results.analysis.functions.analyzed_tight_strings == 1
    assert results.strings.tight_strings == []

    by_value = {s.string: s for s in results.strings.stack_strings}
    assert "HelloWorld" in by_value
    assert "IndirectCall" in by_value

    base = results.metadata.imagebase
    # Direct call is at base + 0x1b (not callee base + 0x54)
    assert by_value["HelloWorld"].function == base
    assert by_value["HelloWorld"].program_counter == base + 0x1B
    # Indirect `call eax` is at base + 0x3e (not 0x0)
    assert by_value["IndirectCall"].function == base
    assert by_value["IndirectCall"].program_counter == base + 0x3E


def test_actual_tightstring_function_skips_stackstrings(tmp_path):
    """functions that actually yield tightstrings are still excluded from stackstring extraction."""
    sample = DATA_DIR / "decode-tightstring" / "bin" / "test-decode-tightstring.exe"
    sig_dir = tmp_path / "sigs"
    sig_dir.mkdir()

    results = floss.pipeline.analyze(
        floss.pipeline.Options(
            sample=sample,
            min_length=4,
            signatures=sig_dir,
            analysis=_stack_and_tight_only(),
        )
    )

    assert {"hello world", "goodbye world"} <= {s.string for s in results.strings.tight_strings}
    tight_fvas = {s.function for s in results.strings.tight_strings}
    assert not any(s.function in tight_fvas for s in results.strings.stack_strings)


def test_false_positive_tightloop_recovers_stackstrings_in_pe(tmp_path):
    """a PE function with a non-tightstring loop still recovers its stackstrings."""
    sample = DATA_DIR / "decode-stackstrings-move-to-global" / "bin" / "test-decode-stackstrings-move-to-global.exe"
    sig_dir = tmp_path / "sigs"
    sig_dir.mkdir()

    results = floss.pipeline.analyze(
        floss.pipeline.Options(
            sample=sample,
            min_length=4,
            signatures=sig_dir,
            analysis=_stack_and_tight_only(),
        )
    )

    assert results.strings.tight_strings == []
    assert "loaded world!" in {s.string for s in results.strings.stack_strings}
