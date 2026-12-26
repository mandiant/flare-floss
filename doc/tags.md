# FLOSS tags

When layout-aware static string extraction is enabled, FLOSS annotates strings
with **tags**. Tags come from embedded databases and expert rules, and let you
filter the listing down to the strings that matter using `--tag`, `--no-tag`, and
`--interesting` (see [usage.md](usage.md#filtering-arguments)).

When the input is not a PE, ELF, or Mach-O file (or its layout cannot be parsed),
FLOSS places all static strings in a single layout node named `binary` that
covers the whole file. Tags, filters, the summary, and the viewer work the same
as for structured inputs; only the layout-derived tags (`#code`, `#reloc`,
`#decoded`) and the section and structure context are unavailable.

This document covers tag consumption: which tags exist and how to filter with
them. Rebuilding and installing the databases is maintenance, documented in
[scripts/tags/README.md](../scripts/tags/README.md). Per-database notes sit next
to the data under [floss/tags/data/](../floss/tags/data/).

## Tag families

A family name matches any tag in that family, so `--tag oss` matches every
open-source library tag, and `--no-tag oss` drops all of them at once.

The multi-tag families are:

| Family | Tags |
|---|---|
| `gp` | `#common`, `#code-junk` |
| `oss` | one tag per library, e.g. `#openssl`, `#zlib`, `#curl` |

The `oss` family derives each library tag from the file name in
`floss/tags/data/oss/` (for example `openssl.jsonl.gz` → `#openssl`).

The remaining tags are single tags, not families, and can be filtered directly:

| Tag | Source |
|---|---|
| `#winapi` | Windows API usage database (`floss/tags/data/winapi/`) |
| `#msvc` | Microsoft C runtime library (`floss/tags/data/crt/`) |
| `#capa` | Expert / capa rules (`floss/tags/data/expert/`) |

A library tag (`oss` family or `#msvc`) is dropped from a file's strings when
fewer than 5 strings in the file carry it. A handful of hits are usually generic
strings such as `System`, `signal`, or `kernel32.dll` that also appear in the
library, not evidence that the library is linked in.

## Match behavior

Tag matching is normalized: a leading `#` is stripped and the tag is lowercased,
so `winapi`, `#WinAPI`, and `#winapi` all match the stored tag `#winapi`. Values
that do not name a family are compared directly. A string matches a `--tag` filter
if any of its tags matches any of the requested tags/families.

## Default rendering

Without `--tag` or `--interesting`, the text view hides strings tagged `#code`,
`#reloc`, or `#code-junk` (known instruction-byte sequences such as `D$0H`, which
supplement code range recovery), mutes `#common`, `#duplicate`, and other tags,
and highlights `#capa`. The HTML viewer deselects the same three tags by default.
JSON output is not affected. To see hidden strings in the text view, select them
explicitly, e.g. `--tag code-junk`.

## Noisy tags and `--interesting`

Some tags mark strings that are rarely interesting during analysis — prevalent
strings, duplicates, or strings that overlap code or relocations:

```
#common  #duplicate  #code  #reloc  #code-junk
```

`--interesting` drops any string carrying a noisy tag, *unless* the string also
carries a highlight tag (such as `#capa` from the expert rules), which is
preserved. This is a fast way to hide boilerplate and focus on distinctive
strings.

## Layout tags

`#code`, `#reloc`, and `#decoded` depend on where a string sits in the file, not
on its text:

- `#decoded`: the string is inside a PE or ELF that FLOSS XOR-decoded.
- `#reloc`: the string overlaps the PE base relocation directory or an ELF
  `SHT_REL`/`SHT_RELA` section.
- `#code`: the string overlaps bytes that are probably instructions. The tag is
  meant to hide printable runs of instruction bytes, such as `D$XHcD$(HcL$(L`.
  - PE: the instructions of the functions lancelot recovers. lancelot also
    starts functions at addresses referenced by operands, which inside `.text`
    are often strings and tables (Delphi `CODE`, VB6, MSVC binaries that merge
    `.rdata` into `.text`). An uncalled function that decodes two zero bytes
    (`add byte ptr [eax/rax], al`) within the first 256 bytes of its entry
    point (before any `ud2` trap in the same block) is treated as data, and its
    instructions are not tagged `#code` unless another function reaches them.
  - ELF with section headers: the `SHF_EXECINSTR` sections.
  - ELF without section headers: executable `PT_LOAD` segments. When such a
    segment also maps the ELF header (the classic layout, where headers,
    `.dynstr`, and `.rodata` share the segment with the code), non-code regions
    known from the program headers (ELF/program headers, `PT_INTERP`, `PT_NOTE`,
    `PT_GNU_EH_FRAME`, and `DT_STRTAB`) and NUL-bounded C strings (or long
    NUL-terminated strings) are excluded from `#code`.

## Where tags come from

Tagging is implemented in [`floss/tags/`](../floss/tags/):

- `gp.py` — global-prevalence (`#common`, `#code-junk`) and hashes
- `oss.py` — open-source library membership
- `winapi.py` — Windows API usage
- `expert.py` — expert/capa rules (`#capa`), plus an optional `#decoded` marker

The databases are tracked with Git LFS and loaded from `floss/tags/data/`. If they
are missing (for example, after a plain clone without Git LFS), tag extraction is
skipped; see [installation.md](installation.md#step-1-check-out-source-code).
