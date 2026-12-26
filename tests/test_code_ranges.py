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

from types import SimpleNamespace
from typing import Optional
from pathlib import Path
from unittest.mock import Mock, MagicMock

import pefile
import pytest
import lancelot
from lancelot.be2utils.binexport2_pb2 import BinExport2

from floss.ranges import Range, Slice, merge_overlapping_ranges
from floss.layout.pe import DATA_FUNCTION_PROBE_BYTES, InstructionAddressIndex, _get_code_ranges

CD = Path(__file__).resolve().parent


# Tests for merge_overlapping_ranges
def test_merge_empty_list():
    """Test merging an empty list of ranges."""
    assert merge_overlapping_ranges([]) == []


def test_merge_no_overlap():
    """Test merging ranges that do not overlap."""
    ranges = [(10, 20), (30, 40), (50, 60)]
    assert merge_overlapping_ranges(ranges) == [(10, 20), (30, 40), (50, 60)]


def test_merge_with_overlap():
    """Test merging ranges that partially overlap."""
    ranges = [(10, 20), (15, 25), (30, 40)]
    assert merge_overlapping_ranges(ranges) == [(10, 25), (30, 40)]


def test_merge_adjacent():
    """Test merging ranges that are right next to each other."""
    ranges = [(10, 20), (21, 30), (31, 40)]
    assert merge_overlapping_ranges(ranges) == [(10, 40)]


def test_merge_fully_contained():
    """Test merging ranges where some are fully contained within others."""
    ranges = [(10, 40), (15, 25), (20, 30)]
    assert merge_overlapping_ranges(ranges) == [(10, 40)]


def test_merge_complex_mix():
    """Test a complex mixture of overlapping, adjacent, and contained ranges."""
    ranges = [(50, 60), (10, 20), (18, 30), (35, 40), (39, 55)]
    # After sorting: [(10, 20), (18, 30), (35, 40), (39, 55), (50, 60)]
    # (10, 20) and (18, 30) -> (10, 30)
    # (35, 40) and (39, 55) -> (35, 55)
    # (35, 55) and (50, 60) -> (35, 60)
    assert merge_overlapping_ranges(ranges) == [(10, 30), (35, 60)]


# Tests for _get_code_ranges
@pytest.fixture(scope="module")
def pe():
    """dotnet-hello.exe: .text RVA 0x2000 -> file offset 0x200, .rsrc RVA 0x4000 -> file offset 0x600."""
    return pefile.PE(
        data=(CD / "data" / "language" / "dotnet" / "dotnet-hello" / "bin" / "dotnet-hello.exe").read_bytes()
    )


def _make_instr(code, call_target=None, operand_index=(), mnemonic_index=None) -> Mock:
    instr = Mock()
    instr.operand_index = list(operand_index)
    instr.raw_bytes = b"\x90" * code if isinstance(code, int) else code
    if mnemonic_index is None:
        instr.mnemonic_index = 0 if call_target is None else 1
    else:
        instr.mnemonic_index = mnemonic_index
    instr.call_target = [] if call_target is None else [call_target]
    return instr


def _make_be2_mocks(bb_instructions: list, flow_graphs: Optional[list] = None):
    """
    Build mock be2 and idx objects.

    bb_instructions: list of lists of (va, size or raw bytes[, call_target[, operand_index[, mnemonic_index]]]) tuples,
        one sub-list per basic block.
    flow_graphs: list of (entry basic block index, basic block indices), default: one flow graph over all blocks.
    """
    be2 = MagicMock()
    idx = MagicMock()

    basic_blocks = {}
    instr_map = {}
    for bb_i, instrs in enumerate(bb_instructions):
        bb = Mock()
        basic_blocks[bb_i] = bb
        instr_map[id(bb)] = [(i, _make_instr(*rest), va) for i, (va, *rest) in enumerate(instrs)]

    if flow_graphs is None:
        flow_graphs = [(0, list(range(len(basic_blocks))))]
    be2.flow_graph = []
    for entry, indices in flow_graphs:
        fg = Mock()
        fg.entry_basic_block_index = entry
        fg.basic_block_index = indices
        be2.flow_graph.append(fg)
    be2.basic_block = basic_blocks
    # mnemonic indices: 0="nop", 1="call", 2="ud2"
    be2.mnemonic = [
        SimpleNamespace(name="nop"),
        SimpleNamespace(name="call"),
        SimpleNamespace(name="ud2"),
    ]
    be2.operand = [SimpleNamespace(expression_index=[0, 1])]
    be2.expression = [
        SimpleNamespace(type=BinExport2.Expression.DEREFERENCE),
        SimpleNamespace(type=BinExport2.Expression.IMMEDIATE_INT),
    ]

    def _bb_instructions(bb):
        return iter(instr_map.get(id(bb), []))

    idx.basic_block_instructions.side_effect = _bb_instructions

    return be2, idx


def test_get_code_ranges_basic(pe):
    """Test basic extraction of code ranges."""
    # base_address = 0x400000, rva = va - base
    # bb1: va 0x402000, size 0x10 -> rva 0x2000, offset 0x200 -> range (0x200, 0x20F)
    # bb2: va 0x402020, size 0x15 -> rva 0x2020, offset 0x220 -> range (0x220, 0x234)
    # bb3: va 0x404000, size 0x20 -> rva 0x4000, offset 0x600 -> range (0x600, 0x61F)
    be2, idx = _make_be2_mocks(
        [
            [(0x402000, 0x10)],
            [(0x402020, 0x15)],
            [(0x404000, 0x20)],
        ]
    )

    slice_ = Slice(buf=b"", range=Range(offset=0, length=0x5000))

    ranges = _get_code_ranges(be2, idx, 0x400000, pe, slice_)

    assert ranges == [
        (0x200, 0x20F),  # bb1: offset 0x200, size 0x10
        (0x220, 0x234),  # bb2: offset 0x220, size 0x15
        (0x600, 0x61F),  # bb3: offset 0x600, size 0x20
    ]


def test_get_code_ranges_skips_invalid_offset(pe):
    """Test that it skips instructions that fall outside the slice."""
    be2, idx = _make_be2_mocks(
        [
            [(0x402000, 0x10)],  # offset 0x200, fits in slice
            [(0x402020, 0x15)],  # offset 0x220, outside slice
            [(0x404000, 0x20)],  # offset 0x600, outside slice
        ]
    )

    # Slice only covers through offset 0x210
    slice_ = Slice(buf=b"", range=Range(offset=0, length=0x210))

    ranges = _get_code_ranges(be2, idx, 0x400000, pe, slice_)

    # Only bb1 should be included
    assert ranges == [(0x200, 0x20F)]


def test_get_code_ranges_handles_pe_error(pe):
    """Test that it handles PEFormatError when getting an offset."""

    be2, idx = _make_be2_mocks(
        [
            [(0x402000, 0x10)],
            [(0x500000, 0x15)],  # RVA 0x100000 is not in any section
            [(0x404000, 0x20)],
        ]
    )

    slice_ = Slice(buf=b"", range=Range(offset=0, length=0x5000))

    ranges = _get_code_ranges(be2, idx, 0x400000, pe, slice_)

    # bb2 should be skipped due to PEFormatError
    assert ranges == [
        (0x200, 0x20F),
        (0x600, 0x61F),
    ]


def test_get_code_ranges_deduplicates_shared_basic_blocks(pe):
    """Test that basic blocks referenced in multiple flow graphs are only processed once."""
    be2, idx = _make_be2_mocks(
        [
            [(0x402000, 0x10)],
            [(0x402020, 0x15)],
        ]
    )

    # Add a second flow graph that shares basic block 0 and basic block 1
    fg2 = Mock()
    fg2.entry_basic_block_index = 0
    fg2.basic_block_index = [0, 1]
    be2.flow_graph.append(fg2)

    slice_ = Slice(buf=b"", range=Range(offset=0, length=0x5000))

    ranges = _get_code_ranges(be2, idx, 0x400000, pe, slice_)

    # Should only contain 2 ranges, not duplicated to 4
    assert ranges == [
        (0x200, 0x20F),
        (0x220, 0x234),
    ]


def test_get_code_ranges_skips_uncalled_data_function_with_local_zero_bytes(pe):
    """Uncalled function decoding `00 00` within DATA_FUNCTION_PROBE_BYTES of entry is treated as data."""
    # fg0: real function at 0x402000 (no zero instruction)
    # fg1: bogus data function at 0x402040 whose entry block decodes ASCII then `00 00` at +8
    be2, idx = _make_be2_mocks(
        [
            [(0x402000, 0x10)],
            [(0x402040, b"test"), (0x402044, b"ing!"), (0x402048, b"\x00\x00")],
        ],
        flow_graphs=[(0, [0]), (1, [1])],
    )

    slice_ = Slice(buf=b"", range=Range(offset=0, length=0x5000))
    ranges = _get_code_ranges(be2, idx, 0x400000, pe, slice_)

    assert ranges == [(0x200, 0x20F)]


def test_get_code_ranges_skips_uncalled_data_function_with_fallthrough_zero_bytes(pe):
    """Bogus string function split across short blocks by ASCII jcc bytes still hits `00 00` within probe window."""
    # fg0: real function at 0x402000
    # fg1: entry at 0x402040 ("Crea") -> bb2 at 0x402044 ("teRemoteThread\x00\x00")
    be2, idx = _make_be2_mocks(
        [
            [(0x402000, 0x10)],
            [(0x402040, b"Crea")],
            [(0x402044, b"teRe"), (0x402048, b"\x00\x00")],
        ],
        flow_graphs=[(0, [0]), (1, [1, 2])],
    )

    slice_ = Slice(buf=b"", range=Range(offset=0, length=0x5000))
    ranges = _get_code_ranges(be2, idx, 0x400000, pe, slice_)

    assert ranges == [(0x200, 0x20F)]


def test_get_code_ranges_keeps_uncalled_real_function_with_distant_zero_bytes(pe):
    """Uncalled vtable/callback/export function whose `00 00` is beyond DATA_FUNCTION_PROBE_BYTES is kept."""
    distant_va = 0x402000 + DATA_FUNCTION_PROBE_BYTES
    be2, idx = _make_be2_mocks(
        [
            [(0x402000, 0x10)],
            [(distant_va, b"\x00\x00")],
        ],
        flow_graphs=[(0, [0, 1])],
    )

    slice_ = Slice(buf=b"", range=Range(offset=0, length=0x5000))
    ranges = _get_code_ranges(be2, idx, 0x400000, pe, slice_)

    assert (0x200, 0x20F) in ranges
    assert (0x200 + DATA_FUNCTION_PROBE_BYTES, 0x200 + DATA_FUNCTION_PROBE_BYTES + 1) in ranges


def test_get_code_ranges_keeps_uncalled_real_function_with_zero_bytes_after_ud2(pe):
    """`00 00` decoded past a `ud2` trap (e.g. inline jump table) does not drop the enclosing function."""
    be2, idx = _make_be2_mocks(
        [
            [(0x402000, 0x10), (0x402010, b"\x0f\x0b", None, (), 2), (0x402012, b"\x00\x00")],
        ],
        flow_graphs=[(0, [0])],
    )

    slice_ = Slice(buf=b"", range=Range(offset=0, length=0x5000))
    ranges = _get_code_ranges(be2, idx, 0x400000, pe, slice_)

    assert ranges == [(0x200, 0x213)]


def test_get_code_ranges_keeps_directly_called_function_and_ignores_indirect_calls(pe):
    """Direct call protects a function; indirect `call [ptr]` does not."""
    # fg0 calls fg1 directly (0x402040) and calls [0x402080] indirectly (operand 0 has DEREFERENCE)
    be2, idx = _make_be2_mocks(
        [
            [(0x402000, 5, 0x402040, ()), (0x402005, 6, 0x402080, (0,))],
            [(0x402040, b"\x00\x00")],
            [(0x402080, b"\x00\x00")],
        ],
        flow_graphs=[(0, [0]), (1, [1]), (2, [2])],
    )

    slice_ = Slice(buf=b"", range=Range(offset=0, length=0x5000))
    ranges = _get_code_ranges(be2, idx, 0x400000, pe, slice_)

    # fg0 and directly-called fg1 kept; indirectly-referenced data fg2 excluded
    assert (0x200, 0x20A) in ranges
    assert (0x240, 0x241) in ranges
    assert (0x280, 0x281) not in ranges


def test_get_code_ranges_preserves_shared_blocks_of_real_functions(pe):
    """If an excluded data function shares a basic block with a real function, that block is still kept."""
    # fg0 (data): bb0 (has 00 00) + shared bb1
    # fg1 (real): bb1 + bb2
    be2, idx = _make_be2_mocks(
        [
            [(0x402000, b"\x00\x00")],
            [(0x402040, 0x10)],
            [(0x402050, 0x10)],
        ],
        flow_graphs=[(0, [0, 1]), (1, [1, 2])],
    )

    slice_ = Slice(buf=b"", range=Range(offset=0, length=0x5000))
    ranges = _get_code_ranges(be2, idx, 0x400000, pe, slice_)

    assert (0x200, 0x201) not in ranges
    assert (0x240, 0x24F) in ranges
    assert (0x250, 0x25F) in ranges


def test_get_code_ranges_rust_hello_keeps_vtable_functions():
    """Local PE probe does not drop real vtable/callback functions in rust-hello.exe (#1495)."""
    path = CD / "data" / "language" / "rust" / "rust-hello" / "bin" / "rust-hello.exe"
    data = path.read_bytes()
    pe = pefile.PE(data=data)
    be2 = lancelot.get_binexport2_from_bytes(data)
    base = lancelot.be2utils.find_be2_base_address(be2)
    idx = InstructionAddressIndex(be2)
    slice_ = Slice.from_bytes(data)

    merged = merge_overlapping_ranges(_get_code_ranges(be2, idx, base, pe, slice_))
    code_bytes = sum(end - start + 1 for start, end in merged)

    # All 13 zero-containing functions in rust-hello.exe are real functions whose `00 00`
    # sits in an inline jump table after `ud2` (>180 bytes past entry); none should be dropped.
    assert code_bytes >= 295000
