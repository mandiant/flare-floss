# FLARE Obfuscated String Solver

## Usage

You can use FLOSS just like you'd use `strings.exe`
 to extract human-readable strings from binary data.
The enhancement that FLOSS provides is that it statically
 analyzes executable files and decodes obfuscated strings.
These include:
* strings encrypted in global memory or deobfuscated onto the heap
* strings manually created on the stack (stackstrings)
* strings created on the stack and then further modified (tight strings)

Since FLOSS also extracts static strings (like `strings.exe`),
 you should consider replacing `strings.exe` with FLOSS
 within your analysis workflow.

Here's a summary of the command line flags and options you
 can provide to FLOSS to modify its behavior.

See `floss -h` for all supported arguments and usage examples.
If you are coming from FLOSS 3.x, see [what changed](#migrating-from-floss-3x).

For a first look at a new sample, start with `floss --summary malware.exe`. It
prints metadata, per-type string counts, a tag histogram, and the most
interesting strings, which is usually enough to decide where to dig next.

### Extract static, obfuscated, and stack strings (default mode)

    floss.exe malware.exe

The default mode for FLOSS is to extract the following string types from an executable file:
- static ASCII and UTF-16LE strings
- stack strings
- tight strings
- obfuscated strings

See the section on [Shellcode analysis](#shellcode) below on how to analyze raw binary files
containing shellcode.

By default, FLOSS uses a minimum string length of four (4).

### Language-specific strings
FLOSS can identify programs compiled from selected programming languages and extract strings that are easier to inspect by humans.

By default, this process is automatic. However, you can use the `--language` argument to manually select or disable this feature.

### Disable string type extraction (`--no-string-type {static,stack,tight,decoded,language,all}`)

When FLOSS searches for static strings, it looks for
 human-readable ASCII and UTF-16 strings across the
 entire binary contents of the file.
This means you may be able to replace `strings.exe` with
 FLOSS in your analysis workflow. However, you may disable
 the extraction of static strings via the `--no-string-type static` switch.

    floss.exe --no-string-type static -- malware.exe

Since `--no-string-type` supports multiple arguments, end the command options with a double dash `--`.

Analogous, you can disable the extraction of obfuscated strings, stackstrings or any combination.

    floss.exe --no-string-type decoded -- malware.exe
    floss.exe --no-string-type stack tight -- malware.exe


### Enable string type extraction (`--string-type {static,stack,tight,decoded,language,all}`)

Sometimes it's easier to specify only the string type(s) you want to extract.
Use the `--string-type` option for that.

    floss.exe --string-type decoded -- malware.exe

Please note that `--string-type` and `--no-string-type` cannot be used at the same time.

### Filtering arguments

These options let you drill into the layout-aware static string listing by
binary section, structure, semantic tag, or content. They are the primary
controls for the layout-aware output that FLOSS enables by default (see the
[Tags](#tags) section and [layout-aware static strings](../README.md#layout-aware-static-strings)
in the README).

Filtering by binary section:

    floss.exe --section .rdata -- malware.exe
    floss.exe --no-section .text -- malware.exe

`--section` keeps only static strings whose containing section is in the given
list; `--no-section` drops them. Both accept multiple names and repeat.

Filtering by binary structure (PE/ELF/Mach-O structures such as the import
table, section headers, etc.):

    floss.exe --structure import-table -- malware.exe
    floss.exe --no-structure symbol-table -- malware.exe

Structure names are slugs and match regardless of separators, so `import-table`,
`import_table`, and `import table` are equivalent. In PE files, `import-table`
covers both the regular and the delay-load import directory. Run `--summary` to
see the structures present in a specific sample.

Filtering by semantic tag:

    floss.exe --tag winapi openssl -- malware.exe
    floss.exe --no-tag crt -- malware.exe

`--tag` keeps strings that carry any of the given tags (or tag families, see the
[Tags](#tags) section); `--no-tag` drops them. Run `--summary` to see the tags
present in a specific sample.

Convenience shortcuts:

    floss.exe --interesting -- malware.exe
    floss.exe --query "http://" -- malware.exe
    floss.exe --max-strings 50 -- malware.exe

- `--interesting` drops strings that carry a "noisy" tag (prevalent, duplicated,
  code, or relocation-related strings, e.g. `#common`, `#duplicate`, `#code`),
  unless they also carry a highlight tag (such as `#capa`).
- `--query REGEX` keeps only strings matching the given regular expression(s).
  Repeatable; patterns are ORed.
- `--max-strings N` caps the emitted strings per section to the top `N` by
  relevance (highlighted first, then untagged, then tagged, ascending by offset).

`--interesting` is a shorthand for the noisy-tag exclusion; the section,
structure, and tag filters can all be combined with each other and with
`--query`.

### Output options

Not all renderers produce the full layout-aware listing. These options select
alternative views:

    floss.exe --plain malware.exe
    floss.exe --summary malware.exe
    floss.exe --columns tags offset structure -- malware.exe

- `--plain` renders a flat list of strings, one per line, without layout context
  or tags. Use it when piping output into line-oriented tools like grep.
- `--summary` emits a concise summary (sample metadata, per-type string counts,
  section counts, a tag histogram, and high-value strings). It is static-only by
  default unless string types are explicitly selected. This is the quickest way
  to see which sections, structures, and tags a sample contains.
- `--columns {tags,offset,structure,encoding}` selects which columns appear in
  the layout view. Valid values are `tags`, `offset`, `structure`, `encoding`;
  the default is `tags` and `offset`.

### Advanced options

    floss.exe -L malware.exe
    floss.exe --signatures /path/to/lib.sig malware.exe
    floss.exe -dd malware.exe
    floss.exe --color never malware.exe

- `-L`/`--large-file` allows processing files larger than the default 64 MB
  limit. Files above this limit abort deobfuscation with an error unless this
  flag is set, because stack/tight/decoded string extraction is expensive.
- `--signatures PATH` specifies a `.sig`/`.pat` file (or directory) used to
  identify library functions for deobfuscation. FLOSS uses its embedded FLIRT
  signatures by default. Signature databases are tracked with Git LFS; see the
  [README](../README.md) for the LFS note.
- `-d`/`--debug` enables debugging output on STDERR. Specify it multiple times
  to increase verbosity: `-d` (debug), `-dd` (TRACE), `-ddd` (SUPERTRACE). These
  levels are most useful to FLOSS developers and when reporting bugs.
- `--color {auto,always,never}` controls ANSI color codes in the results.
  `auto` (the default) colors only during an interactive session.

### Tags

FLOSS tags static strings with semantic context from embedded databases: Windows
API usage, C runtime, global prevalence, open-source libraries, and expert rules.
Filter with `--tag`, `--no-tag`, and `--interesting` as shown above. See
[tags.md](tags.md) for every family and tag, and where each database comes from.

### Environment variables

FLOSS reads the following environment variables:

| Variable | Effect |
|---|---|
| `FLOSS_CACHE_DIR` | directory for the analysis result cache (default: the platform cache directory) |
| `FLOSS_CACHE_ENABLE` | set to `0` to disable result caching (enabled by default) |
| `FLOSS_CACHE_REFRESH` | set to `1` to ignore the cached result and overwrite the entry (disabled by default) |
| `FLOSS_SAVE_WORKSPACE` | set to `1` (or `true`/`yes`/`on`) to save the vivisect workspace next to the sample as `<sample>.viv` during deobfuscation (disabled by default) |
| `FLOSS_LOAD_VIV_WORKSPACE` | set to `1` to load an existing `<sample>.viv` workspace instead of re-analyzing the sample (disabled by default). Workspaces are deserialized with pickle, so only enable this for `.viv` files you trust. Workspaces saved with a different format, vivisect version, or FLIRT signatures are discarded after loading and the sample is re-analyzed |

Result caching is **enabled by default**. The full result document is cached on
first run and reused on later runs, so repeated analyses of the same sample are
fast. Because a cache hit may serve a document written by an earlier run, disable
it with `FLOSS_CACHE_ENABLE=0` (or point `FLOSS_CACHE_DIR` at a scratch
directory) when reproducing or diffing output across code changes.

### Write output as JSON (`-j/--json`)

Write FLOSS results to `stdout` structured in JSON to make it easy to ingest by a script.

    floss.exe -j malware.exe > malware_strings.json

When layout analysis succeeds, the JSON contains the static strings twice: as
the flat `strings.static_strings` list and in the `layout` tree. To emit only one
of those views and roughly halve the output:

    floss.exe -j --json-omit static_strings malware.exe > malware_layout.json
    floss.exe -j --json-omit layout malware.exe > malware_static.json

See [results_document.md](results_document.md) for the relationship between the
two views.

The easiest way to explore this output is the hosted
[web viewer](https://mandiant.github.io/flare-floss/): upload the JSON file, then
filter by tag, structure, or search term, and copy the strings you keep. See
[results_document.md](results_document.md) for the schema itself.

An empty file yields a document with empty string lists and exit code 0. A file
without static strings is analyzed like any other, so shellcode can still yield
stack strings. Errors, such as an unsupported file format, exit non-zero with
the error on stderr, whether or not the file contains strings; earlier versions
exited 0 silently for a string-less file.

### Write a standalone HTML report (`--html`)

Write a self-contained HTML file that opens in a browser with the results already
loaded.

    floss.exe --html malware.exe > malware_strings.html

The report is a copy of the [web viewer](https://mandiant.github.io/flare-floss/)
with the result document embedded. Interactive exploration of the data happens in the browser, the same
way it does when you upload JSON to the hosted viewer. The pip package and
standalone executable include the viewer. From a source checkout, build it first
with `cd viewer && npm install && npm run build`.

`--html` also works on a saved results document:

    floss.exe --html malware_strings.json > malware_strings.html

### Load FLOSS results (automatic)

Loading a saved FLOSS results JSON document is automatic and detected from the file
content, so you can explore results without re-running the analysis.

    floss.exe malware_floss_results.json


### Verbose results (`-v`)

Enable verbose results output, e.g. including function offsets and string encoding.
This does not affect the JSON output.

    floss.exe -v malware.exe


### Quiet mode (`-q/--quiet`)

Suppress status output with `-q` or `--quiet`: the progress bars and log
messages on stderr are hidden and only fatal errors are reported.
Together with `--plain`, the result headers are dropped too and each recovered
string is printed on its own line, without its type.

     floss.exe -q --plain malware.exe


### Minimum string length (`-n/--minimum-length`)

By default, FLOSS searches for human-readable strings
 with a length of at least four characters.
You can use the `-n` or `--minimum-length` options to
 specific a different minimum length.
Supplying a larger minimum length reduces the chances
 of identifying random data that appears to be ASCII;
 however, FLOSS may then pass over short legitimate
 human-readable strings

    floss.exe -n 10 malware.exe


### Decoding function specification (`--analyze-functions`)

You can instruct FLOSS to decode the strings provided
 to specific functions by using the `--analyze-functions`
 option.
By default, FLOSS uses heuristics to identify decoding
 routines in malware.
This mode circumvents the identification phase and skips
 directly to the decoding phase.
If you've previously done analysis on an executable program
 and manually identified the decoding routines, use
 this mode.
This can improve performance as FLOSS by perhaps one-third
 (on the order of seconds, so it is usually _not_ worth it
  to always manually identify decoding routines).
Specify functions by using their hex-encoded virtual address.
Since `--analyze-functions` accepts multiple arguments, end the command options with a double dash `--`.

    floss.exe --analyze-functions 0x401000 0x402000 -- malware.exe


### Install/Uninstall right click menu option for Windows (`--install-right-click-menu/--uninstall-right-click-menu`)

You can use the `--install-right-click-menu` and `--uninstall-right-click-menu` 
 options to install/remove the `Open with FLOSS` option from the right-click menu 
 of the Windows file explorer.

After this option is installed, you can right-click on any file and select `Open with FLOSS`
 to quickly open the target file with FLOSS for analysis.


### <a name="shell-completions"></a>Shell completions (`--print-completion {bash,zsh,tcsh,fish,powershell}`)

FLOSS can print a tab-completion script for your shell. The script is generated
from FLOSS's argument definitions, so flags, choice values (such as
`--string-type static`), and sample file paths all complete as you type.

    floss --print-completion bash

Install the output for your shell:

bash:

    mkdir -p ~/.local/share/bash_completion
    floss --print-completion bash > ~/.local/share/bash_completion/floss
    echo 'source ~/.local/share/bash_completion/floss' >> ~/.bashrc

zsh (requires `compinit`, which most frameworks and default configs run):

    mkdir -p ~/.local/share/zsh/site-functions
    floss --print-completion zsh > ~/.local/share/zsh/site-functions/_floss

fish:

    mkdir -p ~/.config/fish/completions
    floss --print-completion fish > ~/.config/fish/completions/floss.fish

Then restart your shell or start a new one.


## <a name="shellcode"></a>Shellcode analysis options

Malicious shellcode often times contains obfuscated strings or stackstrings.
FLOSS can analyze raw binary files containing shellcode via the `-f/--format` switch. All
options mentioned above can also be applied when analyzing shellcode.

    floss -f sc32 malware.raw32
    floss -f sc64 malware.raw64

With `--format auto` (the default), FLOSS infers the sample format from its
contents. Shellcode is detected from the file name extension when the extension
matches `.sc32`/`.raw32` (32-bit) or `.sc64`/`.raw64` (64-bit); otherwise a file
is treated as a PE or ELF. You only need `-f sc32`/`-f sc64` when the file name
does not follow these conventions or the contents do not identify themselves as
PE/ELF.


## Migrating from FLOSS 3.x

FLOSS 4.0 renames or removes the 3.x flags below. The old spellings fail with an
argument error.

| FLOSS 3.x | FLOSS 4.0 | Notes |
|---|---|---|
| `--only` | `--string-type` | same values, plus `language` and `all` |
| `--no` | `--no-string-type` | same values, plus `language` and `all` |
| `--functions` | `--analyze-functions` | |
| `-l FILE`, `--load FILE` | `floss FILE` | results documents are detected from the file content; 3.x documents still load, without layout or tags |
| `--disable-progress` | `-q`, `--quiet` | `-q` silences the progress bars and the status messages, which are both written to stderr; no flag disables only the progress bars |
| `-H` | `-h` | `-h` now shows all arguments |
| `--language dotnet` | removed | .NET samples are detected automatically |

Two defaults changed:

- Text output is now the layout view with tags and offsets. Scripts that parse
  the text output need `--plain`, which renders the 3.x flat list. The 3.x
  `floss -q sample.exe` output corresponds to `floss -q --plain sample.exe`.
- For Go and Rust samples, 3.x skipped stack, tight, and decoded string
  extraction unless you confirmed a prompt. 4.0 does not prompt and runs them,
  which can take a long time. Use `--string-type static language` for the 3.x
  behavior.

The JSON output (`-j`) keeps all 3.x fields with the same names and types, so
scripts that read 3.x results documents keep working. `static_strings` is no
longer grouped by encoding, and `runtime.start_date` is now UTC. New in 4.0,
see [results_document.md](results_document.md):

- a top-level `layout` tree that describes the file structure
- `section`, `structure`, and `tags` on each static and language string
- `md5`, `sha1`, and `sha256` in `metadata`
- `enable_language_strings`, `enable_layout`, and `enable_tags` in `analysis`
