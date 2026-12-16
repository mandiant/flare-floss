# How command line options compose

FLOSS options act at one of two stages:

1. **Analysis** decides which strings are extracted and stored in the result
   document: `--string-type`/`--no-string-type`, `--language`,
   `--analyze-functions`, `-n`, `-f`, `--signatures`, and `-L`.
   These change the JSON and HTML output too.
2. **Rendering** decides how the result document is shown: the output mode
   (`--json`, `--html`, `--summary`, `--plain`, or the default layout view),
   `-v`, `-q`, `--columns`, `--color`, and the filters (`--section`,
   `--structure`, `--tag`, their `--no-` forms, `--interesting`, `--query`,
   `--max-strings`). These only change text output.

One exception crosses the line: `--summary` also changes analysis (see below).

This page describes the current behavior. For each option on its own, see
[usage.md](usage.md).

## Which renderer runs

FLOSS picks exactly one renderer, in this order:

| Condition | Output |
|---|---|
| `--json` | the result document as JSON |
| `--html` | a standalone HTML report |
| `--summary` | the text summary |
| `--plain`, or no layout tree, or static strings disabled | the classic view |
| otherwise | the layout view |

`--json` and `--html` cannot be combined. All other output options can be
given together, and the earlier row wins: for example, `--summary --plain` prints
the summary, and `--json --tag winapi` prints the full, unfiltered JSON.

In both text views, Go or Rust strings (if any) come after the static strings
in a flat block. Then come the stack, tight, and decoded string sections, one
for each enabled type, even when it is empty.

## `--plain`, `-v`, and `-q`

| | layout view (default) | classic view (`--plain`) |
|---|---|---|
| metadata table | not shown | shown |
| static strings | tree of sections and structures, with tags and offsets | flat list, ASCII then UTF-16LE |
| `-v` | no change to static strings; adds offsets to Go/Rust strings and function details to stack/tight/decoded strings | longer metadata table (hashes, runtime, imagebase, analyzed functions) and offsets on every string |
| `-q` | removes the Go/Rust and stack/tight/decoded headings; the layout tree frame stays | removes the metadata table and all headings |
| `--columns` | used | ignored |

`-q` also hides log messages and progress bars on stderr in every mode.
The tag hide rules (below) apply only to the layout view, so `--plain` shows
strings that the layout view hides, such as `#code` strings.

## `--summary` and string types

- `--summary` is static-only: it does not extract stack, tight, or decoded
  strings. Go/Rust language strings are still extracted when detected.
- `--summary` cannot be combined with `--string-type`, `--no-string-type`, or
  `--analyze-functions`. These combinations exit with an argument error.
- In the summary's "extracted strings" counts, a type that was not extracted
  shows `0`. The classic metadata table shows `Disabled` instead.
- The summary ignores `--plain`, `-v`, `--columns`, and all filters.
- With `--json` or `--html`, the summary is not printed, but it still turns off
  stack, tight, and decoded extraction. So `floss --summary --json` writes a
  static-only result document.
- When FLOSS loads a saved result document, `--summary` marks stack, tight, and
  decoded extraction as disabled, but does not remove those strings from the
  document. `--summary --json` still includes them.

## Filters

**Scope.** Filters only act on static strings in the layout tree, in both the
layout view and `--plain`. They do not filter Go/Rust strings, stack, tight,
or decoded strings, the summary, or JSON/HTML output. If there is no layout tree
(static strings are disabled or layout analysis failed), FLOSS logs a warning
and ignores the filters.

**Composition.** A string is kept only if it passes every active filter. Values
given to one flag are alternatives: `--section .text .rdata`, `--tag winapi crt`,
and `--query a b` keep a string that matches any value. `--no-section`,
`--no-structure`, and `--no-tag` drop a string that matches any value. An
include flag and its `--no-` form cannot be combined.

**Matching.**

- `--section` compares the exact, case-sensitive name of the top-level section
  that contains the string (a child of the file node, or of a Mach-O
  architecture node). Strings in nested nodes belong to their section.
- `--structure` compares slugs: case, `_`, `-`, and spaces do not matter.
- `--tag` and `--no-tag` ignore case and a leading `#`. A family name (`winapi`,
  `crt`, `expert`, `gp`, `oss`) matches any tag in that family.
  FLOSS does not check tag names: an unknown tag gives empty output, with no
  message.
- `--query` is a Python regular expression searched in the string text.

**`--interesting` vs `--no-tag`.** `--interesting` drops every string that has
at least one noisy tag (`#common`, `#duplicate`, `#code`, `#reloc`,
`#code-junk`), even if it also has other tags. A string with a highlight tag
(`#capa`) is always kept. `--no-tag common` drops the same `#common` strings but
has no highlight exception. Both look at all of the string's tags, but the
layout view does not show `#common` when a string has other tags. So a line
shown as `CreateFileA  #winapi` can still be removed by `--interesting`.

**Hide rules.** By default, the layout view hides strings tagged `#code`,
`#reloc`, or `#code-junk`. `--tag` and `--interesting` turn the hide rules off,
because the filter already selected the strings to show. The other filters do
not, so `--query` can match a hidden string and print nothing.

**`--max-strings N`** runs after the other filters. It keeps at most `N`
strings per top-level section, plus `N` strings attached to the file node.
Strings are ranked in this order: highlighted, untagged, with a non-noisy tag,
only noisy tags. In each group, strings up to 256 characters come first, longest
first, then longer strings, shortest first, then by offset. When a section is
capped, the layout view lists its strings in ranked order instead of offset
order. `--plain` always lists them by offset. The cap is applied before the
hide rules, so a section can show fewer than `N` strings in the layout view.

**`--columns`** replaces the default columns (`tags offset`); it does not add
to them. Columns always appear in the order tags, offset, encoding, structure,
whatever order you give them in.

In `--plain`, the metadata table counts all static strings. The heading above
the list counts only the strings that passed the filters.

## `--language`

- Choices: `auto` (default), `go`, `rust`, and `none`. Only Go and Rust have
  language-specific extraction.
- .NET is detected only by `auto`. For a .NET sample, FLOSS extracts no
  language-specific strings and turns off stack, tight, and decoded extraction.
  `--language dotnet` is rejected.
- `--language go` or `--language rust` runs that extractor even when
  identification disagrees. FLOSS then logs a warning, and the metadata reports
  the selected language.
- `--language none` skips language identification. `--no-string-type language`
  still identifies the language but does not extract language strings.
- Any value other than `auto` disables the result cache for that run.
