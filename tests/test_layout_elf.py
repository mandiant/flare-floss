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

import io
from pathlib import Path

from elftools.elf.elffile import ELFFile

from floss.layout import compute_layout
from floss.ranges import Slice, OffsetRanges, merge_overlapping_ranges
from floss.layout.elf import get_text_segment_code_ranges
from floss.layout.base import ELFLayout, SegmentLayout
from floss.layout.extract import collect_strings

CD = Path(__file__).resolve().parent
ELF_DIR = CD / "data" / "elf"

# x86-64 Position Independent Executable (PIE), dynamically linked, not stripped
X86_64_PIE = "055da8e6ccfe5a9380231ea04b850e18.elf"
# ARM64 shared object, dynamically linked, stripped, Android linker
ARM64_SO = "687e79cde5b0ced75ac229465835054931f9ec438816f2827a8be5f3bd474929.elf"
# ARM64 PIE, dynamically linked, stripped
ARM64_LS = "ls"


def _load_layout(name: str):
    path = ELF_DIR / name
    data = path.read_bytes()
    return compute_layout(Slice.from_bytes(data))


def test_elf_layout():
    layout = _load_layout(X86_64_PIE)
    assert isinstance(layout, ELFLayout)
    assert layout.name == "elf"
    assert layout.children
    text_sections = [c for c in layout.children if c.name == ".text"]
    assert len(text_sections) == 1
    assert text_sections[0].offset == 0x10A0
    assert text_sections[0].slice.range.length == 0x1C5


def test_elf_section_names():
    # x86-64, not stripped: executable code section, dynamic string table, and symbol table all present
    layout = _load_layout(X86_64_PIE)
    names = {child.name for child in layout.children}
    assert ".text" in names
    assert ".dynstr" in names
    assert ".symtab" in names


def test_elf_structures_present():
    layout = _load_layout(X86_64_PIE)
    assert layout.structures_by_address[0x0].name == "elf header"
    assert layout.structures_by_address[0x40].name == "program header"
    assert layout.structures_by_address[0x39D0].name == "section header"
    assert layout.structures_by_address[0x3C8].name == "symbol table"  # .dynsym
    assert layout.structures_by_address[0x4A0].name == "string table"  # .dynstr


def test_elf_code_and_reloc_offsets():
    layout = _load_layout(X86_64_PIE)
    # .text (offset 0x10a0, size 0x1c5) is fully covered by code ranges;
    # it merges with adjacent exec sections (.plt etc.) so we check coverage, not exact range
    assert layout.code_offsets.overlaps(0x10A0, 0x10A0 + 0x1C5 - 1)
    assert (0x568, 0x66F) in layout.relocation_offsets.ranges  # .rela.dyn + .rela.plt merged


def test_arm64_so_android_note_section():
    # Android shared object has an Android-specific note section absent from standard Linux ELFs
    layout = _load_layout(ARM64_SO)
    names = {child.name for child in layout.children}
    assert ".note.android.ident" in names


def test_arm64_ls_stripped():
    # stripped binary has no symbol table
    layout = _load_layout(ARM64_LS)
    names = {child.name for child in layout.children}
    assert ".symtab" not in names


def test_elf_segment_fallback():
    # Test fallback to segments when section headers are missing/corrupted
    path = ELF_DIR / X86_64_PIE
    data = bytearray(path.read_bytes())

    # Verify ELFCLASS64
    assert data[4] == 2
    # Corrupt e_shoff (set 8 bytes at offset 40 to 0)
    data[40:48] = b"\x00" * 8
    # Corrupt e_shnum (set 2 bytes at offset 60 to 0)
    data[60:62] = b"\x00\x00"

    layout = compute_layout(Slice.from_bytes(bytes(data)))
    assert isinstance(layout, ELFLayout)
    assert layout.children
    for child in layout.children:
        assert isinstance(child, SegmentLayout)
        assert child.name.startswith("segment_")


def test_elf_code_offsets_inclusive_end():
    layout = _load_layout(X86_64_PIE)
    # The last executable section (.fini) ends at 0x1275, so the last executable byte is 0x1274
    assert 0x1274 in layout.code_offsets
    assert 0x1275 not in layout.code_offsets


def test_elf_code_offsets_nested_slice():
    data = (ELF_DIR / X86_64_PIE).read_bytes()
    standalone = compute_layout(Slice.from_bytes(data))
    assert isinstance(standalone, ELFLayout)

    k = 0x400
    outer = b"\x00" * k + data + b"\x00" * 0x100
    nested = compute_layout(Slice.from_bytes(outer).slice(k, len(data)))
    assert isinstance(nested, ELFLayout)

    expected = [(start + k, end + k) for start, end in standalone.code_offsets.ranges]
    assert nested.code_offsets.ranges == expected
    assert nested.relocation_offsets.ranges == [(s + k, e + k) for s, e in standalone.relocation_offsets.ranges]


# (offset, size) of Elf64_Shdr fields
SHDR64_FIELDS = {
    "sh_type": (4, 4),
    "sh_flags": (8, 8),
    "sh_offset": (24, 8),
    "sh_size": (32, 8),
    "sh_link": (40, 4),
    "sh_entsize": (56, 8),
}


def _load_patched_pie(section_name: str, **fields: int):
    """load X86_64_PIE with the given section header fields overwritten"""
    data = bytearray((ELF_DIR / X86_64_PIE).read_bytes())
    elf = ELFFile(io.BytesIO(bytes(data)))
    header = elf.header["e_shoff"] + elf.get_section_index(section_name) * elf.header["e_shentsize"]
    for field, value in fields.items():
        offset, size = SHDR64_FIELDS[field]
        data[header + offset : header + offset + size] = value.to_bytes(size, "little")
    return compute_layout(Slice.from_bytes(bytes(data)))


def _child_names(layout) -> set:
    return {child.name for child in layout.children}


def test_elf_symtab_with_bad_link_is_kept():
    # pyelftools rejects a symbol table whose sh_link is not a string table
    layout = _load_patched_pie(".symtab", sh_link=0)
    assert isinstance(layout, ELFLayout)
    assert ".symtab" in _child_names(layout)
    assert "symbol table" in {s.name for s in layout.structures_by_address.values()}


def test_elf_relr_with_bad_entsize_is_kept():
    SHT_RELR = 19
    layout = _load_patched_pie(".rela.dyn", sh_type=SHT_RELR, sh_entsize=0)
    assert isinstance(layout, ELFLayout)
    assert ".rela.dyn" in _child_names(layout)


def test_elf_rela_with_bad_entsize_keeps_relocations():
    layout = _load_patched_pie(".rela.plt", sh_entsize=8)
    assert isinstance(layout, ELFLayout)
    assert ".rela.plt" in _child_names(layout)
    # .rela.plt: offset 0x628, size 0x48
    assert layout.relocation_offsets.overlaps(0x628, 0x628 + 0x48 - 1)


def test_elf_compressed_section_without_chdr_is_dropped():
    # neither the typed nor the raw section can be built when the Elf_Chdr is missing,
    # which must drop only this section, not the whole ELF layout
    data = (ELF_DIR / X86_64_PIE).read_bytes()
    rodata = ELFFile(io.BytesIO(data)).get_section_by_name(".rodata")
    assert rodata is not None
    flags = rodata["sh_flags"]
    SHF_COMPRESSED = 0x800
    layout = _load_patched_pie(".rodata", sh_flags=flags | SHF_COMPRESSED, sh_offset=len(data) - 4)
    assert isinstance(layout, ELFLayout)
    names = _child_names(layout)
    assert ".rodata" not in names
    assert ".text" in names


def test_elf_empty_relocation_section_does_not_hide_the_next_one():
    # .rela.dyn: offset 0x568, now empty; .rela.plt: offset 0x628, size 0x48
    layout = _load_patched_pie(".rela.dyn", sh_size=0)
    assert isinstance(layout, ELFLayout)
    assert layout.relocation_offsets.overlaps(0x560, 0x630)


def _strip_section_headers(data: bytes) -> bytes:
    """Zero out e_shoff / e_shnum / e_shstrndx in a 64-bit ELF to trigger segment fallback."""
    patched = bytearray(data)
    assert patched[4] == 2  # ELFCLASS64
    patched[40:48] = b"\x00" * 8  # e_shoff
    patched[60:62] = b"\x00\x00"  # e_shnum
    patched[62:64] = b"\x00\x00"  # e_shstrndx
    return bytes(patched)


def test_elf_sectionless_classic_recovers_strings():
    """Section-less classic-layout ELF (offset-0 PF_X) must not tag .dynstr/.rodata/PT_INTERP as #code."""
    raw = _strip_section_headers((ELF_DIR / ARM64_LS).read_bytes())
    layout = compute_layout(Slice.from_bytes(raw))
    assert isinstance(layout, ELFLayout)
    layout.extract_strings(4)
    layout.tag_strings([])

    by_text = {s.string.string: s for s in collect_strings(layout)}
    # PT_INTERP string
    assert "/lib/ld-linux-aarch64.so.1" in by_text
    assert "#code" not in by_text["/lib/ld-linux-aarch64.so.1"].tags
    # .dynstr symbol and .rodata strings in classic offset-0 PF_X segment
    assert "libc.so.6" in by_text
    assert "#code" not in by_text["libc.so.6"].tags


def test_elf_sectionless_classic_android_so_recovers_unpreceded_rodata_string():
    """First-in-section strings (>= 12 chars, NUL-terminated) and PT_INTERP/PT_NOTE/DT_STRTAB stay non-#code."""
    raw = _strip_section_headers((ELF_DIR / ARM64_SO).read_bytes())
    layout = compute_layout(Slice.from_bytes(raw))
    assert isinstance(layout, ELFLayout)
    layout.extract_strings(4)
    layout.tag_strings([])

    by_text = {s.string.string: s for s in collect_strings(layout)}
    assert "/system/bin/linker64" in by_text
    assert "#code" not in by_text["/system/bin/linker64"].tags
    assert "AppDataService do exit " in by_text
    assert "#code" not in by_text["AppDataService do exit "].tags


def test_elf_sectionless_classic_keeps_x86_immediates_as_code():
    """Short NUL-terminated printable runs following non-NUL opcode bytes (e.g. x86-64 immediates) stay #code."""
    # Construct a minimal segment buffer:
    # - x86-64 `mov rax, [rsp+0x30]; cmp rax, 0x1000` -> \x8b D$0H= \x00 (preceded by non-NUL \x8b)
    # - x86-64 `mov qword [rsp+0x40], 0x31`           -> \xc7 D$@1 \x00 (preceded by non-NUL \xc7)
    # - real C string in .rodata                      -> \x00 hello_world \x00
    # - long unpreceded NUL-terminated C string       -> \xfe http://example.org \x00
    # - non-NUL-terminated code junk                  -> \x90 ABCD \xff
    # - NUL-bounded UTF-16LE string                   -> \x00\x00 W\x00i\x00d\x00e\x00 \x00\x00
    payload = (
        b"\x48\x8bD$0H=\x00\x10\x00\x00"
        b"\x48\xc7D$@1\x00\x00\x00"
        b"\x00hello_world\x00"
        b"\xfehttp://example.org\x00"
        b"\x90ABCD\xff"
        b"\x00\x00" + "Wide".encode("utf-16le") + b"\x00\x00"
    )
    # Use a real ELF header object with no overlapping PHDR ranges in the payload region
    base_elf_bytes = _strip_section_headers((ELF_DIR / X86_64_PIE).read_bytes())
    buf = base_elf_bytes[:0x1000] + payload
    elf = ELFFile(io.BytesIO(buf))
    code_ranges = get_text_segment_code_ranges(elf, buf, 0, 0, len(buf))
    code = OffsetRanges.from_merged_ranges(merge_overlapping_ranges(code_ranges))

    def overlaps(needle: bytes) -> bool:
        off = buf.index(needle, 0x1000)
        return code.overlaps(off, off + len(needle) - 1)

    # x86-64 immediates / displacements and non-NUL-terminated runs remain #code
    assert overlaps(b"D$0H=")
    assert overlaps(b"D$@1")
    assert overlaps(b"ABCD")

    # real C strings (NUL-bounded, long NUL-terminated, NUL-bounded UTF-16LE) are NOT #code
    assert not overlaps(b"hello_world")
    assert not overlaps(b"http://example.org")
    assert not overlaps("Wide".encode("utf-16le"))


def test_elf_sectionless_classic_go_hello_zero_x86_false_negatives():
    """On section-less x86-64 go-hello, x86 immediate code sequences (e.g. D$0H=, D$@1) stay tagged #code."""
    go_hello = CD / "data" / "language" / "go" / "go-hello" / "bin" / "go-hello"
    orig_bytes = go_hello.read_bytes()
    orig_layout = compute_layout(Slice.from_bytes(orig_bytes))
    assert isinstance(orig_layout, ELFLayout)

    stripped = _strip_section_headers(orig_bytes)
    stripped_layout = compute_layout(Slice.from_bytes(stripped))
    assert isinstance(stripped_layout, ELFLayout)
    stripped_layout.extract_strings(4)
    stripped_layout.tag_strings([])

    # Every string inside ground-truth executable sections of go-hello remains tagged #code
    gt_code = orig_layout.code_offsets
    missed = [
        s.string.string
        for s in collect_strings(stripped_layout)
        if gt_code.overlaps(s.offset, s.offset + s.string.slice.range.length - 1) and "#code" not in s.tags
    ]
    assert missed == []


def test_elf_sectionless_classic_nested_slice():
    """Classic section-less ELF code offsets shift properly when nested inside a parent slice."""
    raw = _strip_section_headers((ELF_DIR / ARM64_SO).read_bytes())
    standalone = compute_layout(Slice.from_bytes(raw))
    assert isinstance(standalone, ELFLayout)

    k = 0x400
    outer = b"\x00" * k + raw + b"\x00" * 0x100
    nested = compute_layout(Slice.from_bytes(outer).slice(k, len(raw)))
    assert isinstance(nested, ELFLayout)

    expected = [(start + k, end + k) for start, end in standalone.code_offsets.ranges]
    assert nested.code_offsets.ranges == expected
