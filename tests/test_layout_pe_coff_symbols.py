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

"""COFF symbol and string tables of unstripped PE files (MinGW, Rust) are marked as structures."""

import struct

import pytest
from test_layout_pe_delay_import import RDATA_SIZE, HEADERS_SIZE, build_pe

from floss.pipeline import tag_layout, compute_layout
from floss.layout.base import PELayout
from floss.layout.extract import collect_strings

# offset of PointerToSymbolTable in the COFF file header of the PE built by build_pe:
# 0x40 (e_lfanew) + 4 (PE signature) + 8 (Machine, NumberOfSections, TimeDateStamp)
POINTER_TO_SYMBOL_TABLE = 0x4C
OVERLAY_OFFSET = HEADERS_SIZE + RDATA_SIZE
COFF_SYMBOL_SIZE = 18


def coff_symbol(name: bytes) -> bytes:
    """a symbol record with an 8 byte name field: a short name, or 4 zero bytes and a string table offset."""
    assert len(name) == 8
    return name + struct.pack("<IhHBB", 0, 1, 0x20, 2, 0)


def build_unstripped_pe(symbol_table_size: int | None = None, string_table_size: int | None = None) -> bytes:
    """PE32 with GetProcAddress in .rdata and a COFF symbol table and string table in the overlay.

    The symbol table has `_entry` as a short name, and `ExitProcess` and `VirtualAlloc` as long names.
    """
    rdata = bytearray(RDATA_SIZE)
    rdata[0x10 : 0x10 + 15] = b"GetProcAddress\x00"

    long_names = b"ExitProcess\x00VirtualAlloc\x00"
    first, second = 4, 4 + len(b"ExitProcess\x00")
    symbols = [
        coff_symbol(b"_entry\x00\x00"),
        coff_symbol(struct.pack("<II", 0, first)),
        coff_symbol(struct.pack("<II", 0, second)),
    ]
    symtab = b"".join(symbols)
    strtab = struct.pack("<I", 4 + len(long_names) if string_table_size is None else string_table_size) + long_names

    data = bytearray(build_pe(bytes(rdata), {}))
    assert len(data) == OVERLAY_OFFSET
    count = len(symbols) if symbol_table_size is None else symbol_table_size
    struct.pack_into("<II", data, POINTER_TO_SYMBOL_TABLE, OVERLAY_OFFSET, count)
    return bytes(data) + symtab + strtab


def structures_by_string(buf: bytes) -> dict[str, str]:
    layout = compute_layout(buf, 4)
    assert isinstance(layout, PELayout)
    tag_layout(layout, enable_tags=False)
    return {s.string.string: s.structure for s in collect_strings(layout)}


def test_coff_symbol_and_string_tables_are_marked():
    structures = structures_by_string(build_unstripped_pe())

    # short names are stored in the symbol records, long names in the string table
    assert structures["_entry"] == "symbol table"
    assert structures["ExitProcess"] == "string table"
    assert structures["VirtualAlloc"] == "string table"

    # strings in data sections stay without a structure
    assert structures["GetProcAddress"] == ""


def test_stripped_pe_has_no_coff_structures():
    layout = compute_layout(build_pe(bytes(RDATA_SIZE), {}), 4)
    assert isinstance(layout, PELayout)
    assert {s.name for s in layout.structures_by_address.values()}.isdisjoint({"symbol table", "string table"})


@pytest.mark.parametrize(
    "symbol_table_size",
    [
        0x7FFFFFFF,  # symbol table extends far beyond the end of the file
        0,  # PointerToSymbolTable is set but there are no symbols
    ],
)
def test_invalid_coff_symbol_table_is_ignored(symbol_table_size):
    structures = structures_by_string(build_unstripped_pe(symbol_table_size=symbol_table_size))
    assert "symbol table" not in structures.values()
    assert "string table" not in structures.values()


def test_coff_string_table_size_is_clamped_to_the_file():
    # the string table claims to be larger than the file; it must not be dropped or crash the layout
    structures = structures_by_string(build_unstripped_pe(string_table_size=0x7FFFFFFF))
    assert structures["_entry"] == "symbol table"
    assert structures["ExitProcess"] == "string table"
