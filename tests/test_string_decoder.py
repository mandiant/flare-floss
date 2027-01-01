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

import codecs

import pytest
import viv_utils

from floss.utils import make_emulator, extract_strings
from floss.string_decoder import extract_delta_bytes
from floss.decoding_manager import Delta, Snapshot, emulate_function

BASE = 0x1000
SP = 0x9000


def decode(before: bytes, after: bytes, writes):
    """get the strings from a routine that changes memory from before to after, writes are (start, end) offsets"""

    def snapshot(data):
        size = len(data)
        return Snapshot([(BASE, BASE + size, (BASE, size, 6, "test"), data)], SP, 0)

    writelog = [(0, BASE + start, bytes(end - start)) for start, end in writes]
    delta = Delta(snapshot(before), snapshot(after), writelog)
    return [
        (delta_bytes.address + s.offset - BASE, s.string)
        for delta_bytes in extract_delta_bytes(delta, 0)
        for s in extract_strings(delta_bytes.bytes, 4)
    ]


def test_decode_to_empty_buffer():
    after = b"\x00\x00evil.example\x00\x00\x00"
    assert decode(bytes(len(after)), after, [(2, 15)]) == [(2, "evil.example")]


def test_decode_to_reused_buffer():
    before = b"first.example\x00\x00\x00"
    after = b"other.example\x00\x00\x00"
    assert decode(before, after, [(0, 14)]) == [(0, "other.example")]


@pytest.mark.parametrize(
    "writes",
    [
        pytest.param([(7, 33)], id="characters"),
        # the buffer is already empty, so the routine doesn't write the high bytes
        pytest.param([(i, i + 1) for i in range(7, 33, 2)], id="low-bytes"),
    ],
)
def test_decode_utf16_to_empty_buffer(writes):
    before = b"static\x00" + bytes(26)
    after = b"static\x00" + "evil.example\x00".encode("utf-16le")
    assert decode(before, after, writes) == [(7, "evil.example")]


def test_decode_in_place():
    # digits, spaces, and punctuation aren't written
    after = b"\x00[connect to evil-host 10.20.30.40 port 8443]\x00"
    before = codecs.encode(after.decode("ascii"), "rot13").encode("ascii")
    writes = [(i, i + 1) for i, c in enumerate(after) if chr(c).isalpha()]
    assert decode(before, after, writes) == [(1, "[connect to evil-host 10.20.30.40 port 8443]")]


def test_decode_in_place_few_changes():
    # only two different characters are replaced, like in the test file decode-in-place-unchanged-bytes
    before = b"sxcrxt passwyrd\x00h\x00t\x00t\x00p\x00\x00\x00"
    after = b"secret password\x00h\x00t\x00t\x00p\x00\x00\x00"
    assert decode(before, after, [(1, 2), (4, 5), (12, 13)]) == [(0, "secret password")]


def test_decode_utf16_in_place():
    # zero bytes and characters that are equal to the key aren't written
    key = ord("e")
    after = "evil.example\x00".encode("utf-16le")
    before = bytes(c if c in (0, key) else c ^ key for c in after)
    writes = [(i, i + 1) for i, c in enumerate(after) if c not in (0, key)]
    assert decode(before, after, writes) == [(0, "evil.example")]


def test_decode_utf16_in_place_after_ascii():
    # the x belongs to the ASCII data, even though it's followed by a zero byte like the characters of the UTF-16 string
    after = b"\x01ax\x00" + "evil".encode("utf-16le") + b"\x01"
    before = b"\x01ax\x00" + "fvim".encode("utf-16le") + b"\x01"
    assert decode(before, after, [(4, 5), (10, 11)]) == [(4, "evil")]


def test_decode_long_data_in_place():
    # the complete data exceeds the maximum string length, so still extract its parts
    after = b"".join(b"Write-Host 1%04d;" % i for i in range(200))
    before = bytes(c ^ 1 if chr(c).isalpha() else c for c in after)
    writes = [(i, i + 1) for i, c in enumerate(after) if chr(c).isalpha()]
    assert [string for _, string in decode(before, after, writes)] == ["Write", "Host"] * 200


def test_emulate_function_logs_unchanged_writes(tmp_path):
    path = tmp_path / "test.raw32"
    path.write_bytes(
        b"\x68\xfe\xfe\xfe\xfe"  # push 0xfefefefe, the initial stack data
        b"\x68test"  # push "test"
        b"\x83\xc4\x08"  # add esp, 8
        b"\xc3"  # ret
    )
    vw = viv_utils.getShellcodeWorkspaceFromFile(str(path), "i386")
    fva = vw.getFunctions()[0]
    emu = make_emulator(vw)
    emu.setProgramCounter(fva)

    delta = emulate_function(emu, viv_utils.InstructionFunctionIndex(vw), fva, 0, 100)[-1]
    sp = delta.pre.sp
    assert [(va, data) for _, va, data in delta.writes] == [(sp - 4, b"\xfe" * 4), (sp - 8, b"test")]
    assert [(d.address, d.bytes) for d in extract_delta_bytes(delta, 0)] == [(sp - 8, b"test" + b"\xfe" * 4)]


def test_ignore_old_data_after_decoded_string():
    before = b"a.much.longer.example\x00"
    after = b"evil.testnger.example\x00"
    assert decode(before, after, [(0, 9)]) == [(0, "evil.test")]


def test_ignore_old_data_after_second_decoded_string():
    # the zero byte between the strings isn't written
    before = b"\x00\x00\x00\x00\x00a.much.longer.example\x00"
    after = b"evil\x00evil.testnger.example\x00"
    assert decode(before, after, [(0, 4), (5, 14)]) == [(0, "evil"), (5, "evil.test")]


def test_ignore_existing_string_between_decoded_strings():
    before = b"\x00" * 10 + b"static.string\x00" + b"\x00" * 10
    after = b"evil.test\x00" + b"static.string\x00" + b"evil.demo\x00"
    assert decode(before, after, [(0, 10), (24, 34)]) == [(0, "evil.test"), (24, "evil.demo")]


@pytest.mark.parametrize(
    "before,after,writes",
    [
        pytest.param(b"static.string\x00\x01", b"static.string\x00\x02", [(14, 15)], id="next-to-change"),
        pytest.param(b"\x01static.string\x01", b"\x02static.string\x02", [(0, 1), (14, 15)], id="between-changes"),
        pytest.param(b"\x01s\x00t\x00a\x00t\x00\x01", b"\x02s\x00t\x00a\x00t\x00\x02", [(0, 1), (9, 10)], id="utf16"),
        # written, but with the same data
        pytest.param(b"string\x00\x00\x01", b"string\x00\x00\x02", [(0, 6), (8, 9)], id="unchanged"),
        # the emulator logs, but doesn't execute, writes that exceed the memory section
        pytest.param(b"string\x00\x00\x01", b"string\x00\x00\x02", [(0, 99), (8, 9)], id="ignored-write"),
    ],
)
def test_ignore_existing_strings(before, after, writes):
    assert decode(before, after, writes) == []
