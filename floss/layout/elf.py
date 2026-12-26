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

"""ELF layout construction."""

from __future__ import annotations

import io
import re
import logging
from typing import Any, Dict, List, Tuple, Iterable, Optional, Sequence

from elftools.elf.dynamic import DynamicSegment
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import Section
from elftools.elf.constants import P_FLAGS, SH_FLAGS
from elftools.common.exceptions import ELFError

from floss.ranges import Range, Slice, OffsetRanges, merge_overlapping_ranges
from floss.strings import ASCII_BYTE, extract_unicode_strings
from floss.layout.base import Layout, ELFLayout, Structure, SectionLayout, SegmentLayout
from floss.layout.types import Tag, ExtractedString

logger = logging.getLogger("floss.layout.elf")


def elf_has_valid_sections(elf: ELFFile, limit: int) -> bool:
    shoff = elf.header.get("e_shoff", 0)
    shnum = elf.header.get("e_shnum", 0)
    shentsize = elf.header.get("e_shentsize", 0)
    if shoff == 0 or shnum == 0 or shentsize == 0:
        return False

    try:
        expected_shentsize = elf.structs.Elf_Shdr.sizeof()
    except Exception:
        return False

    if shentsize < expected_shentsize:
        return False

    sh_end = shoff + shnum * shentsize
    return sh_end <= limit


def elf_has_valid_segments(elf: ELFFile, limit: int) -> bool:
    phoff = elf.header.get("e_phoff", 0)
    phnum = elf.header.get("e_phnum", 0)
    phentsize = elf.header.get("e_phentsize", 0)
    if phnum == 0 or phnum >= 0xFFFF:
        return False
    if phoff == 0 or phentsize == 0:
        return False

    try:
        expected_phentsize = elf.structs.Elf_Phdr.sizeof()
    except Exception:
        return False

    if phentsize < expected_phentsize:
        return False

    ph_end = phoff + phnum * phentsize
    return ph_end <= limit


def iter_sections_robust(elf: ELFFile) -> Iterable[Any]:
    try:
        num_sections = elf.num_sections()
    except Exception as e:
        logger.warning("failed to get number of sections: %s", e)
        return

    for i in range(num_sections):
        try:
            yield elf.get_section(i)
        except Exception as e:
            # the typed section classes validate more than we need (e.g. the sh_link target type),
            # but only the header fields are used here, so fall back to a plain section.
            section = get_raw_section(elf, i)
            if section is None:
                logger.warning("failed to parse section %d: %s", i, e)
                continue

            logger.warning("failed to parse section %d, using its raw header: %s", i, e)
            yield section


def get_raw_section(elf: ELFFile, index: int) -> Optional[Section]:
    try:
        header = elf._get_section_header(index)  # type: ignore[attr-defined]
    except Exception:
        return None

    try:
        name = elf._get_section_name(header)  # type: ignore[attr-defined]
    except Exception:
        name = f"unnamed_section_{index}"

    try:
        # reads the Elf_Chdr of a SHF_COMPRESSED section, which may be missing
        return Section(header, name, elf)
    except Exception:
        return None


def get_relocations_elf(slice_: Slice, elf: ELFFile) -> List[Tuple[int, int]]:
    if not elf_has_valid_sections(elf, slice_.range.length):
        return []

    ranges: List[Tuple[int, int]] = []

    for section in iter_sections_robust(elf):
        if section["sh_type"] in ("SHT_REL", "SHT_RELA"):
            offset = section["sh_offset"]
            size = section["sh_size"]

            if size == 0:
                # would become an inverted range that hides the following relocation range
                continue

            if not slice_.contains_range(offset, size):
                logger.warning("relocation directory points to an invalid location, skipping")
                continue

            ranges.append((slice_.offset + offset, slice_.offset + offset + size - 1))
    return merge_overlapping_ranges(ranges)


# printable text, including line breaks, as in "HTTP/1.1\r\nHost: %s\r\n"
TEXT_RE = re.compile(rb"[%s\r\n]{4,}" % ASCII_BYTE)

# Minimum length for a NUL-terminated printable run NOT preceded by NUL to be
# treated as non-code in a classic ELF PF_X segment. Requiring a leading NUL for
# shorter runs filters out x86/ARM immediates and displacements (which follow
# non-NUL opcodes), while >= 12 still catches unpreceded strings (e.g. first
# string in .rodata) without tripping on 8-byte movabs immediates.
UNPRECEDED_TEXT_MIN_LEN = 12


def _get_phdr_noncode_ranges(elf: ELFFile, seg_offset: int, seg_vaddr: int, seg_size: int) -> List[Tuple[int, int]]:
    """
    Return exact non-code half-open ranges ``[start, end)`` relative to ``seg_offset``
    that are identified by the ELF file/program headers alone (no section headers needed).
    """
    ranges: List[Tuple[int, int]] = []

    ehsize = elf.header.get("e_ehsize", 0)
    if seg_offset == 0 and ehsize > 0:
        ranges.append((0, min(seg_size, ehsize)))

    phoff = elf.header.get("e_phoff", 0)
    phsize = elf.header.get("e_phentsize", 0) * elf.header.get("e_phnum", 0)
    if phsize > 0 and seg_offset <= phoff < seg_offset + seg_size:
        rel = phoff - seg_offset
        ranges.append((rel, min(seg_size, rel + phsize)))

    strtab_va: Optional[int] = None
    strtab_size: Optional[int] = None

    for i in range(elf.num_segments()):
        try:
            segment = elf.get_segment(i)
            header = segment.header
        except Exception:
            continue

        ptype = header["p_type"]
        if ptype in ("PT_INTERP", "PT_NOTE", "PT_GNU_EH_FRAME"):
            off = header["p_offset"]
            sz = header["p_filesz"]
            if sz > 0 and seg_offset <= off < seg_offset + seg_size:
                rel = off - seg_offset
                ranges.append((rel, min(seg_size, rel + sz)))
        elif ptype == "PT_DYNAMIC" and isinstance(segment, DynamicSegment):
            try:
                for tag in segment.iter_tags():
                    if tag.entry.d_tag == "DT_STRTAB":
                        strtab_va = tag.entry.d_val
                    elif tag.entry.d_tag == "DT_STRSZ":
                        strtab_size = tag.entry.d_val
            except Exception:
                continue

    if strtab_va is not None and strtab_size and strtab_size > 0:
        if seg_vaddr <= strtab_va < seg_vaddr + seg_size:
            rel = strtab_va - seg_vaddr
            ranges.append((rel, min(seg_size, rel + strtab_size)))

    return ranges


def get_text_segment_code_ranges(
    elf: ELFFile, data: bytes, offset: int, vaddr: int, size: int
) -> List[Tuple[int, int]]:
    """
    Estimate code ranges in a classic (offset-0) PF_X segment when section headers are absent.

    Without section headers, the executable segment of the classic ELF layout maps the ELF/program
    headers, PT_INTERP, PT_NOTE, .dynstr, the code, and .rodata together. Exact non-code regions
    known from the program headers are excluded first, along with NUL-terminated printable strings
    that are either preceded by NUL (matching C string tables while avoiding x86/ARM immediates)
    or at least ``UNPRECEDED_TEXT_MIN_LEN`` characters long.

    Returns inclusive ranges relative to the ELF file.
    """
    buf = data[offset : offset + size]
    excluded: List[Tuple[int, int]] = _get_phdr_noncode_ranges(elf, offset, vaddr, len(buf))

    for m in TEXT_RE.finditer(buf):
        start, end = m.start(), m.end()
        if buf[end : end + 1] != b"\x00":
            continue
        if start == 0 or buf[start - 1 : start] == b"\x00" or (end - start) >= UNPRECEDED_TEXT_MIN_LEN:
            excluded.append((start, end))

    for s in extract_unicode_strings(buf, 4):
        start = s.offset
        end = start + 2 * len(s.string)
        if buf[end : end + 2] != b"\x00\x00":
            continue
        if start < 2 or buf[start - 2 : start] == b"\x00\x00" or len(s.string) >= UNPRECEDED_TEXT_MIN_LEN:
            excluded.append((start, end))

    ranges: List[Tuple[int, int]] = []
    cursor = 0
    for start, end in sorted(excluded):
        if start > cursor:
            ranges.append((offset + cursor, offset + start - 1))
        cursor = max(cursor, end)
    if cursor < len(buf):
        ranges.append((offset + cursor, offset + len(buf) - 1))
    return ranges


def collect_elf_structures(slice_: Slice, elf: ELFFile) -> Sequence[Structure]:
    structures: List[Structure] = []

    # ELF file header: 52 bytes (32-bit) or 64 bytes (64-bit)
    header_size = 52 if elf.elfclass == 32 else 64
    if slice_.contains_range(0, header_size):
        structures.append(Structure(slice=slice_.slice(0, header_size), name="elf header"))

    # Program header table
    phoff = elf.header["e_phoff"]
    phentsize = elf.header["e_phentsize"]
    phnum = elf.header["e_phnum"]
    if phnum > 0 and phentsize > 0:
        ph_total = phentsize * phnum
        if slice_.contains_range(phoff, ph_total):
            structures.append(Structure(slice=slice_.slice(phoff, ph_total), name="program header"))

    # Section header table
    shoff = elf.header["e_shoff"]
    shentsize = elf.header["e_shentsize"]
    shnum = elf.header["e_shnum"]
    if shnum > 0 and shentsize > 0:
        sh_total = shentsize * shnum
        if slice_.contains_range(shoff, sh_total) and elf_has_valid_sections(elf, slice_.range.length):
            structures.append(Structure(slice=slice_.slice(shoff, sh_total), name="section header"))

    # String tables (.shstrtab, .strtab, .dynstr) and symbol tables (.symtab, .dynsym)
    if elf_has_valid_sections(elf, slice_.range.length):
        for section in iter_sections_robust(elf):
            if section["sh_size"] == 0:
                continue
            if section["sh_type"] == "SHT_NOBITS":
                continue

            offset = section["sh_offset"]
            size = section["sh_size"]

            if not slice_.contains_range(offset, size):
                continue

            if section["sh_type"] == "SHT_STRTAB":
                structures.append(Structure(slice=slice_.slice(offset, size), name="string table"))
            elif section["sh_type"] in {"SHT_SYMTAB", "SHT_DYNSYM"}:
                structures.append(Structure(slice=slice_.slice(offset, size), name="symbol table"))

    return structures


def compute_elf_layout(slice_: Slice, xor_key: int | None) -> Layout:
    data = slice_.data

    elf = ELFFile(io.BytesIO(data))

    structures = collect_elf_structures(slice_, elf)
    relocation_offsets = OffsetRanges.from_merged_ranges(get_relocations_elf(slice_, elf))

    structures_by_address: Dict[int, Structure] = {}
    for structure in structures:
        for offset in structure.slice.range:
            structures_by_address[offset] = structure

    # Collect valid file-backed sections/segments, sorted by offset, deduplicating overlaps.
    # For sections: SHT_NOBITS sections (.bss, .noptrbss) have no file content; skip them.
    # For segments: PT_LOAD segments are main focus.
    # Also track executable parts (SHF_EXECINSTR or PF_X) for #code tagging.
    layout_elements: List[Tuple[int, int, str, bool]] = []  # (offset, size, name, is_exec)
    # executable segments that also map the ELF header: classic text segments (offset, vaddr, size)
    text_segments: List[Tuple[int, int, int]] = []

    use_sections = elf_has_valid_sections(elf, slice_.range.length)
    if use_sections:
        for idx, section in enumerate(iter_sections_robust(elf)):
            if section["sh_size"] == 0:
                continue
            if section["sh_type"] == "SHT_NOBITS":
                continue

            try:
                name = section.name
            except (ELFError, IndexError, UnicodeDecodeError) as e:
                name = f"unnamed_section_{idx}"
                logger.warning("failed to get section name for section %d: %s", idx, e)

            offset = section["sh_offset"]
            size = section["sh_size"]
            is_exec = bool(section["sh_flags"] & SH_FLAGS.SHF_EXECINSTR)

            if offset >= slice_.range.length:
                logger.warning("section %s out of range", name)
                continue

            if offset + size > slice_.range.length:
                size_orig = size
                size = slice_.range.length - offset
                logger.warning(
                    "section size %s out of range, truncating from 0x%x to 0x%x bytes", name, size_orig, size
                )

            layout_elements.append((offset, size, name, is_exec))
    else:
        logger.debug("ELF section headers missing or invalid, using segments for layout")
        if not elf_has_valid_segments(elf, slice_.range.length):
            raise ELFError("ELF program headers missing or invalid")
        num_segments = elf.num_segments()

        for i in range(num_segments):
            try:
                segment_header = elf.get_segment(i).header

                if segment_header["p_type"] not in ("PT_LOAD", 1):
                    continue

                if segment_header["p_filesz"] == 0:
                    continue

                offset = segment_header["p_offset"]
                size = segment_header["p_filesz"]
                is_exec = bool(segment_header["p_flags"] & P_FLAGS.PF_X)
                name = f"segment_{i}_{segment_header['p_type']}"

                if offset >= slice_.range.length:
                    logger.warning("segment %s out of range", name)
                    continue

                if offset + size > slice_.range.length:
                    size_orig = size
                    size = slice_.range.length - offset
                    logger.warning(
                        "segment size %s out of range, truncating from 0x%x to 0x%x bytes", name, size_orig, size
                    )

                if is_exec and offset == 0:
                    text_segments.append((offset, segment_header["p_vaddr"], size))
                    is_exec = False

                layout_elements.append((offset, size, name, is_exec))
            except Exception as e:
                logger.warning("failed to parse segment %d: %s", i, e)
                continue

    # Build code_offsets from executable parts before constructing the layout.
    layout_elements.sort(key=lambda t: t[0])
    exec_ranges: List[Tuple[int, int]] = [
        (slice_.offset + offset, slice_.offset + offset + size - 1)
        for offset, size, _name, is_exec in layout_elements
        if is_exec
    ]
    for offset, vaddr, size in text_segments:
        exec_ranges.extend(
            (slice_.offset + start, slice_.offset + end)
            for start, end in get_text_segment_code_ranges(elf, data, offset, vaddr, size)
        )
    code_offsets = OffsetRanges.from_merged_ranges(merge_overlapping_ranges(exec_ranges))

    layout = ELFLayout(
        slice=slice_,
        name="elf",
        xor_key=xor_key,
        relocation_offsets=relocation_offsets,
        code_offsets=code_offsets,
        structures_by_address=structures_by_address,
    )

    if xor_key:
        layout.name += f" (XOR decoded with key: 0x{xor_key:x})"

    # Sort by offset, then skip any element that overlaps a previously added one.
    cursor = 0
    for offset, size, name, _is_exec in layout_elements:
        if offset < cursor:
            logger.debug("element %s overlaps previous element, skipping", name)
            continue
        if use_sections:
            layout.add_child(SectionLayout(slice=slice_.slice(offset, size), name=name))
        else:
            layout.add_child(SegmentLayout(slice=slice_.slice(offset, size), name=name))
        cursor = offset + size

    return layout
