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

"""PE layout construction."""

from __future__ import annotations

import struct
import logging
import functools
import itertools
from typing import Any, Set, Dict, List, Tuple, Optional, Sequence, NamedTuple

import pefile
import lancelot
from lancelot.be2utils.binexport2_pb2 import BinExport2

from floss.ranges import Range, Slice, OffsetRanges, timing, merge_overlapping_ranges
from floss.layout.base import (
    Layout,
    PELayout,
    Structure,
    SectionLayout,
    SegmentLayout,
    ResourceLayout,
)
from floss.layout.types import Tag, ExtractedString

logger = logging.getLogger("floss.layout.pe")


PE_RESOURCE_TYPES = {
    1: "Cursors",
    2: "Bitmaps",
    3: "Icons",
    4: "Menus",
    5: "Dialogs",
    6: "String Tables",
    7: "Font Directories",
    8: "Fonts",
    9: "Accelerators",
    10: "RCData",
    11: "Message Tables",
    12: "Cursor Groups",
    14: "Icon Groups",
    16: "Version Info",
    17: "DLGInclude",
    19: "Plug and Play",
    20: "VXD",
    21: "Animated Cursors",
    22: "Animated Icons",
    23: "HTML",
    24: "Manifest",
    240: "DLGInit",  # MFC specific
    241: "Toolbars",  # MFC specific
}


def get_physical_offset_from_rva(pe: pefile.PE, rva: int) -> int:
    """
    Map an RVA to a file offset, requiring the RVA to be backed by file bytes.

    pefile maps RVAs in a section's virtual padding to offsets in the next section.
    This helper raises PEFormatError if the RVA is beyond a section's SizeOfRawData
    or the file length. RVAs not in any section map to themselves only when they
    fall within the SizeOfHeaders and the file length.

    The section's raw PointerToRawData is used as written in the section header.
    pefile's get_PointerToRawData_adj rounds it down to FileAlignment, which moves
    the section's file bytes when the pointer is not aligned (goblin and the
    section node offsets in compute_pe_layout use the raw pointer).
    """
    section = pe.get_section_by_rva(rva)
    if section is not None:
        virtual_offset = rva - section.get_VirtualAddress_adj()
        if virtual_offset >= section.SizeOfRawData:
            raise pefile.PEFormatError(f"RVA 0x{rva:x} is in virtual padding (not backed by file)")
        offset = section.PointerToRawData + virtual_offset
        if offset >= len(pe.__data__):
            raise pefile.PEFormatError(f"RVA 0x{rva:x} is beyond end of file")
        return offset

    if rva < len(pe.__data__) and (pe.OPTIONAL_HEADER is None or rva < pe.OPTIONAL_HEADER.SizeOfHeaders):
        return rva

    raise pefile.PEFormatError(f"RVA 0x{rva:x} cannot be mapped to a physical file offset")


def get_reloc_offsets(slice: Slice, pe: pefile.PE) -> Set[int]:
    ret: Set[int] = set()

    directory_index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]

    if pe.OPTIONAL_HEADER is None or pe.OPTIONAL_HEADER.DATA_DIRECTORY is None:
        return ret

    try:
        dir_entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[directory_index]
    except IndexError:
        return ret

    rva = dir_entry.VirtualAddress
    try:
        offset = get_physical_offset_from_rva(pe, rva)
    except pefile.PEFormatError as e:
        logger.warning("failed to get offset for relocation directory RVA 0x%x: %s", rva, e)
        return ret

    size = dir_entry.Size

    if not slice.contains_range(offset, size):
        logger.warning("relocation directory points to an invalid location, skipping")
        return ret

    for fo in slice.range.slice(offset, size):
        ret.add(fo)

    return ret


MAX_CODE_VIRTUAL_EXTENT = 1 << 30
MAX_CODE_EXECUTABLE_EXTENT = 16 << 20
PAGE_SIZE = 0x1000
HEADER_ALIGNMENT = 0x200
IMAGE_SCN_MEM_EXECUTE = 0x20000000


def _align_up(value: int, alignment: int) -> int:
    if alignment < 2:
        return value
    rem = value % alignment
    return value if rem == 0 else value + alignment - rem


def get_code_analysis_skip_reason(pe: pefile.PE, file_size: int) -> Optional[str]:
    """
    Decide from the section table whether lancelot's code analysis would be too expensive.

    lancelot maps the image at its full virtual size and disassembles every executable
    page, so the cost is driven by the virtual extent of the image and the sum of the
    executable sections' virtual sizes, neither of which is bounded by the file size.
    Returns a reason to skip the analysis, or None to run it.
    """
    opt = pe.OPTIONAL_HEADER
    if opt is None:
        return None

    base = opt.ImageBase
    section_alignment = opt.SectionAlignment
    max_end = base + _align_up(min(opt.SizeOfHeaders, file_size), HEADER_ALIGNMENT)
    executable = 0
    for section in pe.sections:
        vsize = _align_up(section.Misc_VirtualSize, section_alignment)
        max_end = max(max_end, base + section.VirtualAddress + vsize)
        if section.Characteristics & IMAGE_SCN_MEM_EXECUTE:
            executable += vsize

    extent = _align_up(max_end, PAGE_SIZE) - base
    if extent > MAX_CODE_VIRTUAL_EXTENT:
        return f"virtual extent 0x{extent:x} exceeds 0x{MAX_CODE_VIRTUAL_EXTENT:x}"
    if executable > MAX_CODE_EXECUTABLE_EXTENT:
        return f"executable extent 0x{executable:x} exceeds 0x{MAX_CODE_EXECUTABLE_EXTENT:x}"
    return None


class InstructionAddressIndex:
    """
    The part of lancelot.be2utils.BinExport2Index that _get_code_ranges uses.

    BinExport2Index also indexes every flow graph edge, which takes many minutes
    on large binaries (millions of edges with python-lancelot 0.10.1).
    """

    def __init__(self, be2: "lancelot.BinExport2"):
        self.be2 = be2
        self.addresses: List[int] = []
        next_address = 0
        for instruction in be2.instruction:
            address = instruction.address if instruction.HasField("address") else next_address
            self.addresses.append(address)
            next_address = address + len(instruction.raw_bytes)

    def basic_block_instructions(self, basic_block):
        for index in lancelot.be2utils.BinExport2Index.instruction_indices(basic_block):
            yield index, self.be2.instruction[index], self.addresses[index]


# Maximum byte distance from a flow graph's entry VA to probe for a `00 00`
# (`add byte ptr [eax/rax], al`) instruction when deciding whether an uncalled
# lancelot function is actually data inside an executable section. Keeping the
# probe local avoids dropping real vtable/callback/export functions that only
# hit `00 00` much later (e.g. in an inline jump table).
DATA_FUNCTION_PROBE_BYTES = 256


class _BasicBlockCode(NamedTuple):
    address: Optional[int]
    ranges: List[Tuple[int, int]]
    zero_instruction_vas: List[int]
    call_targets: Set[int]


def _get_code_ranges(
    be2: "lancelot.BinExport2",
    idx: InstructionAddressIndex,
    base_address: int,
    pe: pefile.PE,
    slice_: Slice,
) -> List[Tuple[int, int]]:
    """
    Extract and return the raw, unmerged code ranges from a PE file.

    lancelot also starts functions at addresses referenced by instruction operands
    that look like code. Inside an executable section these are often strings and
    tables (Delphi CODE, VB6, MSVC binaries with .rdata merged into .text, older
    Go binaries), and lancelot then decodes the data as instructions. An uncalled
    function that decodes two zero bytes (`add byte ptr [eax/rax], al`) within
    DATA_FUNCTION_PROBE_BYTES of its entry VA (before any `ud2` trap in the same
    block) is treated as data, so its instructions are not emitted as code ranges
    unless another non-data function also reaches them.
    """

    # cache because getting the offset is slow
    @functools.lru_cache(maxsize=None)
    def get_offset_from_rva_cached(rva):
        try:
            return get_physical_offset_from_rva(pe, rva)
        except pefile.PEFormatError as e:
            logger.warning("%s", str(e))
            return None

    mnemonics = [mnemonic.name for mnemonic in be2.mnemonic]

    def is_indirect(instruction) -> bool:
        # for `call [ptr]`, BinExport2 lists the address of the pointer as the call target
        return any(
            be2.expression[expression_index].type == BinExport2.Expression.DEREFERENCE
            for operand_index in instruction.operand_index
            for expression_index in be2.operand[operand_index].expression_index
        )

    basic_blocks: Dict[int, Optional[_BasicBlockCode]] = {}

    def get_basic_block(basic_block_index: int) -> Optional[_BasicBlockCode]:
        if basic_block_index in basic_blocks:
            return basic_blocks[basic_block_index]

        try:
            basic_block = be2.basic_block[basic_block_index]
        except IndexError:
            logger.warning("lancelot basic block index %d out of range, skipping", basic_block_index)
            basic_blocks[basic_block_index] = None
            return None

        address: Optional[int] = None
        ranges: List[Tuple[int, int]] = []
        zero_instruction_vas: List[int] = []
        call_targets: Set[int] = set()
        seen_ud2 = False
        current_range: Optional[Tuple[int, int]] = None
        for _instruction_index, instruction, instruction_address in idx.basic_block_instructions(basic_block):
            if address is None:
                address = instruction_address
            size = len(instruction.raw_bytes)
            mnemonic = mnemonics[instruction.mnemonic_index] if instruction.mnemonic_index < len(mnemonics) else ""
            if mnemonic == "ud2":
                seen_ud2 = True
            elif not seen_ud2 and instruction.raw_bytes[:2] == b"\x00\x00":
                zero_instruction_vas.append(instruction_address)
            if mnemonic.startswith("call") and not is_indirect(instruction):
                # BinExport2 also lists the return address when a function starts there
                call_targets.update(
                    target for target in instruction.call_target if target != instruction_address + size
                )

            va = instruction_address
            rva = va - base_address
            offset = get_offset_from_rva_cached(rva)
            if offset is None:
                if current_range is not None:
                    ranges.append(current_range)
                    current_range = None
                continue

            if size == 0:
                continue

            if not slice_.contains_range(offset, size):
                logger.warning("lancelot identified code at an invalid location, skipping instruction at 0x%x", rva)
                if current_range is not None:
                    ranges.append(current_range)
                    current_range = None
                continue

            start = slice_.offset + offset
            end = slice_.offset + offset + size - 1
            if current_range is None:
                current_range = (start, end)
            elif start == current_range[1] + 1:
                current_range = (current_range[0], end)
            else:
                ranges.append(current_range)
                current_range = (start, end)
        if current_range is not None:
            ranges.append(current_range)

        code = _BasicBlockCode(address, ranges, zero_instruction_vas, call_targets)
        basic_blocks[basic_block_index] = code
        return code

    called: Set[int] = set()
    data_functions: List[int] = []
    for flow_graph in be2.flow_graph:
        entry = get_basic_block(flow_graph.entry_basic_block_index)
        function_address = entry.address if entry is not None else None
        has_local_zero = False
        for basic_block_index in flow_graph.basic_block_index:
            code = get_basic_block(basic_block_index)
            if code is None:
                continue
            called.update(code.call_targets)
            if not has_local_zero and function_address is not None:
                has_local_zero = any(
                    0 <= va - function_address < DATA_FUNCTION_PROBE_BYTES for va in code.zero_instruction_vas
                )
        if has_local_zero and function_address is not None:
            data_functions.append(function_address)

    data = {address for address in data_functions if address not in called}

    code_ranges: List[Tuple[int, int]] = []
    seen_basic_blocks: Set[int] = set()
    for flow_graph in be2.flow_graph:
        entry = get_basic_block(flow_graph.entry_basic_block_index)
        if entry is not None and entry.address in data:
            continue

        for basic_block_index in flow_graph.basic_block_index:
            if basic_block_index in seen_basic_blocks:
                continue
            seen_basic_blocks.add(basic_block_index)

            code = get_basic_block(basic_block_index)
            if code is not None:
                code_ranges.extend(code.ranges)
    return code_ranges


def collect_pe_structures(slice_: Slice, pe: pefile.PE) -> Sequence[Structure]:
    structures = []

    for section in sorted(pe.sections, key=lambda s: s.PointerToRawData):
        offset = section.get_file_offset()
        size = section.sizeof()

        structures.append(
            Structure(
                slice=slice_.slice(offset, size),
                name="section header",
            )
        )

    import_descriptors = [(dll, dll.struct.Name) for dll in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])]
    import_descriptors += [(dll, dll.struct.szName) for dll in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", [])]
    for dll, rva in import_descriptors:
        try:
            dll_name = dll.dll.decode("ascii")
        except UnicodeDecodeError:
            continue

        size = len(dll_name)
        try:
            offset = get_physical_offset_from_rva(pe, rva)
        except pefile.PEFormatError as e:
            logger.warning("failed to get offset for import DLL name RVA 0x%x: %s", rva, e)
            continue

        # pefile substitutes this placeholder for DLL names it rejects; it is not the file content
        if dll.dll != b"*invalid*" and slice_.contains_range(offset, size):
            structures.append(
                Structure(
                    slice=slice_.slice(offset, size),
                    name="import table",
                )
            )

        for entry in dll.imports:
            if entry.name is None:
                continue

            if entry.name_offset is None:
                continue

            try:
                symbol_name = entry.name.decode("ascii")
            except UnicodeDecodeError:
                continue

            offset = entry.name_offset
            size = len(symbol_name)
            if not slice_.contains_range(offset, size):
                continue

            structures.append(
                Structure(
                    slice=slice_.slice(offset, size),
                    name="import table",
                )
            )

    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        exp = pe.DIRECTORY_ENTRY_EXPORT
        if hasattr(exp, "name") and exp.name:
            try:
                dll_name = exp.name.decode("ascii")
                rva = exp.struct.Name
                size = len(dll_name)
                offset = get_physical_offset_from_rva(pe, rva)

                structures.append(
                    Structure(
                        slice=slice_.slice(offset, size),
                        name="export table",
                    )
                )
            except (UnicodeDecodeError, pefile.PEFormatError) as e:
                logger.warning("failed to parse export table DLL name: %s", e)

        if hasattr(exp, "symbols"):
            for entry in exp.symbols:
                if entry.name is None:
                    continue

                if entry.name_offset is None:
                    continue

                try:
                    symbol_name = entry.name.decode("ascii")
                except UnicodeDecodeError:
                    continue

                offset = entry.name_offset
                size = len(symbol_name)

                structures.append(
                    Structure(
                        slice=slice_.slice(offset, size),
                        name="export table",
                    )
                )

                if entry.forwarder:
                    try:
                        forwarder_name = entry.forwarder.decode("ascii")
                    except UnicodeDecodeError:
                        continue
                    offset = entry.forwarder_offset
                    size = len(forwarder_name)
                    structures.append(
                        Structure(
                            slice=slice_.slice(offset, size),
                            name="export table",
                        )
                    )

    if hasattr(pe, "RICH_HEADER") and pe.RICH_HEADER:
        key_bytes = pe.RICH_HEADER.key

        rich_sig_offset = pe.__data__.find(b"Rich", 0x40, pe.DOS_HEADER.e_lfanew)
        # The structure end is 'Rich' (4) + key (4) = 8 bytes
        rich_end = rich_sig_offset + 8

        # Find the start of rich header by looking for 'DanS' XORed with the key
        xor_dans = bytes(a ^ b for a, b in zip(b"DanS", key_bytes))
        rich_start = pe.__data__.rfind(xor_dans, 0x40, rich_sig_offset)

        if rich_sig_offset != -1 and rich_start != -1:
            structures.append(Structure(slice=slice_.slice(rich_start, rich_end - rich_start), name="rich header"))

    return structures


def compute_pe_layout(slice_: Slice, xor_key: int | None, depth: int = 0) -> Layout:
    data = slice_.data

    try:
        pe = pefile.PE(data=data)
    except pefile.PEFormatError as e:
        raise ValueError("pefile failed to load workspace") from e

    structures = collect_pe_structures(slice_, pe)
    reloc_offsets = OffsetRanges.from_offsets(get_reloc_offsets(slice_, pe))

    structures_by_address = {}
    for structure in structures:
        for offset in structure.slice.range:
            structures_by_address[offset] = structure

    be2: Optional[lancelot.BinExport2] = None
    skip_reason = get_code_analysis_skip_reason(pe, len(data))
    if skip_reason is not None:
        logger.warning("skipping lancelot code analysis: %s", skip_reason)
    else:
        with timing("lancelot: load workspace"):
            try:
                be2 = lancelot.get_binexport2_from_bytes(data)
            except ValueError as e:
                logger.warning("lancelot failed to load workspace: %s", e)
            except BaseException as e:
                if isinstance(e, (KeyboardInterrupt, SystemExit)):
                    raise
                logger.warning("lancelot failed critically (panic): %s", e)

    # contains the file offsets of bytes that are part of recognized instructions.
    code_offsets = OffsetRanges()
    if be2:
        with timing("lancelot: find code"):
            base_address = lancelot.be2utils.find_be2_base_address(be2)
            idx = InstructionAddressIndex(be2)
            code_ranges = _get_code_ranges(be2, idx, base_address, pe, slice_)
            merged_code_ranges = merge_overlapping_ranges(code_ranges)
            code_offsets = OffsetRanges.from_merged_ranges(merged_code_ranges)

    layout = PELayout(
        slice=slice_,
        name="pe",
        xor_key=xor_key,
        reloc_offsets=reloc_offsets,
        code_offsets=code_offsets,
        structures_by_address=structures_by_address,
    )

    if xor_key:
        layout.name += f" (XOR decoded with key: 0x{xor_key:x})"

    for section in pe.sections:
        if section.SizeOfRawData == 0:
            continue

        try:
            name = section.Name.partition(b"\x00")[0].decode("utf-8")
        except UnicodeDecodeError:
            name = "(invalid)"

        # raw file position of the section bytes; pefile's get_PointerToRawData_adj()
        # rounds this down to FileAlignment, which is the loader's view, not the file's
        offset = section.PointerToRawData
        size = section.SizeOfRawData

        if offset > slice_.range.end:
            logger.warning("section %s out of range", name)
            continue

        if offset + size > slice_.range.length:
            size_orig = size
            size = slice_.range.length - offset
            assert size >= 0
            logger.warning("section size %s out of range, truncating from 0x%x to 0x%x bytes", name, size_orig, size)

        layout.add_child(SectionLayout(slice=slice_.slice(offset, size), name=name, section=section))

    # segment that contains all data until the first section
    offset = 0
    size = layout.children[0].offset - slice_.range.offset
    layout.add_child(
        SegmentLayout(
            slice=slice_.slice(offset, size),
            name="header",
        )
    )

    # segment that contains all data after the last section
    # aka. "overlay"
    last_section: Layout = layout.children[-1]
    if last_section.end < layout.end:
        offset = last_section.end - layout.offset
        size = layout.end - last_section.end
        layout.add_child(
            SegmentLayout(
                slice=slice_.slice(offset, size),
                name="overlay",
            )
        )

    # the "overlay" may contain Authenticode digital signatures
    security = None
    if pe.OPTIONAL_HEADER is not None and pe.OPTIONAL_HEADER.DATA_DIRECTORY is not None:
        try:
            security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        except IndexError:
            pass

    if security is not None and security.VirtualAddress and security.Size - 1 > 0:
        overlay: Layout = layout.children[-1]
        if overlay.name != "overlay":
            logger.debug("expected overlay to be present")
            # tread with caution

        if overlay.end < (security.VirtualAddress + security.Size - 1):
            logger.debug("overlay ends before authenticode digital signature")
        else:
            overlay.add_child(
                SegmentLayout(
                    slice=slice_.slice(security.VirtualAddress, security.Size - 1),
                    name="Authenticode digital signature",
                )
            )

    # add segments for any gaps between sections.
    # overlapping children (malformed PEs) do not produce a gap.
    gaps = [
        SegmentLayout(
            slice=slice_.slice(prior.end - layout.offset, current.offset - prior.end),
            name="gap",
        )
        for prior, current in itertools.pairwise(layout.children)
        if prior.end < current.offset
    ]
    for gap in gaps:
        layout.add_child(gap)

    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):

        def collect_pe_resources(dir_data: pefile.ResourceDirData, path: Tuple[str, ...] = ()) -> Sequence[Layout]:
            resources: List[Layout] = []
            for entry in dir_data.entries:
                if entry.name:
                    name = str(entry.name)
                else:
                    name = str(entry.id)
                    if not path and entry.id in PE_RESOURCE_TYPES:
                        name = PE_RESOURCE_TYPES[entry.id]

                epath = path + (name,)

                if hasattr(entry, "directory"):
                    resources.extend(collect_pe_resources(entry.directory, epath))

                else:
                    rva = entry.data.struct.OffsetToData
                    try:
                        offset = get_physical_offset_from_rva(pe, rva)
                    except pefile.PEFormatError as e:
                        logger.warning("failed to get offset for resource RVA 0x%x: %s", rva, e)
                        continue

                    size = entry.data.struct.Size

                    if not slice_.contains_range(offset, size):
                        logger.warning("resource '%s' points to an invalid location, skipping", "/".join(epath))
                        continue

                    logger.debug("resource: %s, size: 0x%x", "/".join(epath), size)

                    resources.append(
                        ResourceLayout(
                            slice=slice_.slice(offset, size),
                            name="rsrc: " + "/".join(epath),
                        )
                    )

            return resources

        resources = collect_pe_resources(pe.DIRECTORY_ENTRY_RESOURCE)

        for resource in resources:
            # parse content of resources, such as embedded PE files
            from floss.layout import LayoutNestingError, compute_layout

            if resource.slice.range == slice_.range:
                raise LayoutNestingError(f"resource '{resource.name}' covers the enclosing PE")

            resource.add_child(compute_layout(resource.slice, depth + 1))

        for resource in resources:
            # place resources into their parent section, usually .rsrc
            container = next(
                filter(lambda candidate: candidate.offset <= resource.offset < candidate.end, layout.children)
            )
            container.add_child(resource)

    return layout
