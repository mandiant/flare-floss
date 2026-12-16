#!/usr/bin/env python3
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

"""
Build OSS string databases from vcpkg static libraries.

This script automates the "vcpkg & jh" technique described in readme.md:

  1. install static libraries via vcpkg
  2. extract string features via jh
  3. convert to JSONL and compress with gzip

It is intentionally modular so the underlying extractor (jh today) can be
swapped for a more minimal tool later without rewriting the orchestration.

Within a single library, the same string collapses to one entry (when
``--no-deduplicate`` is not passed). After the merge, the strings of each
database's reviewed deny list (``floss/tags/data/deny/<database>.txt``) are
removed from that database; this covers the extra databases, such as the
MSVC CRT, too.

A string that two or more databases still hold cannot tell the libraries
apart. The script logs a warning for each database that has such strings, but
does not remove them. ``--add-shared`` adds them to the deny lists, in blocks
under a comment that lists the other databases, for a person to review.
``--filter-only`` applies the deny lists to the existing databases without a build.
"""

from __future__ import annotations

import os
import re
import sys
import gzip
import json
import time
import shutil
import logging
import pathlib
import argparse
import subprocess
from typing import Set, Dict, List, Tuple, Callable, Optional, Sequence
from collections import Counter
from dataclasses import field, dataclass

from floss.tags import data_root

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("build_oss_db")


class BuildError(Exception):
    """Raised when a single library cannot be built; the caller decides whether to abort or continue."""


class UnsupportedPlatformError(BuildError):
    """Raised when a library does not support the target triplet/platform."""


@dataclass(frozen=True)
class BuildConfig:
    triplet: str
    compiler: str
    profile: str
    libraries: List[str]
    output_dir: pathlib.Path
    vcpkg_root: Optional[pathlib.Path]
    jh_path: Optional[pathlib.Path]
    lancelot_dir: Optional[pathlib.Path]
    deny_dir: pathlib.Path
    extra_databases: Tuple[pathlib.Path, ...] = ()
    deduplicate: bool = True
    continue_on_error: bool = False


def make_db_entry(
    string: str,
    library_name: Optional[str],
    library_version: Optional[str],
    file_path: Optional[str],
    function_name: Optional[str],
    line_number: Optional[int] = None,
) -> dict:
    """Construct a database entry using the standard OSS schema."""
    return {
        "string": string,
        "library_name": library_name,
        "library_version": library_version,
        "file_path": file_path,
        "function_name": function_name,
        "line_number": line_number,
    }


@dataclass
class ParseResult:
    """Result of parsing jh JSONL output for a single library."""

    entries: List[dict]
    num_objects: int
    num_functions: int


@dataclass
class LibraryMetrics:
    library: str
    version: str
    triplet: str
    num_objects: int = 0
    num_functions: int = 0
    num_raw_entries: int = 0
    total_entries: int = 0
    duration_seconds: float = 0.0
    error: Optional[str] = None

    def as_dict(self) -> dict:
        return {
            "library": self.library,
            "version": self.version,
            "triplet": self.triplet,
            "num_objects": self.num_objects,
            "num_functions": self.num_functions,
            "num_raw_entries": self.num_raw_entries,
            "total_entries": self.total_entries,
            "duration_seconds": round(self.duration_seconds, 2),
            "error": self.error,
        }


def run(
    cmd: List[str],
    cwd: Optional[pathlib.Path] = None,
    check: bool = True,
) -> subprocess.CompletedProcess:
    """Run a subprocess and return its output."""
    logger.debug("running: %s", " ".join(cmd))
    result = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
    )
    if check and result.returncode != 0:
        raise subprocess.CalledProcessError(
            result.returncode,
            cmd,
            output=result.stdout,
            stderr=result.stderr,
        )
    return result


class Vcpkg:
    """Thin wrapper around a vcpkg installation."""

    def __init__(self, vcpkg_root: Optional[pathlib.Path] = None):
        self.exe = self._find_executable(vcpkg_root)
        self.root = self._resolve_root(vcpkg_root)
        self.installed_dir = self.root / "installed"
        self.info_dir = self.installed_dir / "vcpkg" / "info"

    def _find_executable(self, vcpkg_root: Optional[pathlib.Path]) -> pathlib.Path:
        # 1. Executable bundled inside the provided root.
        if vcpkg_root:
            for name in ("vcpkg.exe", "vcpkg"):
                candidate = vcpkg_root / name
                if candidate.exists():
                    return candidate.resolve()

        # 2. Executable on PATH.
        exe = shutil.which("vcpkg")
        if exe:
            return pathlib.Path(exe).resolve()

        # 3. Executable inside VCPKG_ROOT.
        env_root = os.environ.get("VCPKG_ROOT")
        if env_root:
            for name in ("vcpkg.exe", "vcpkg"):
                candidate = pathlib.Path(env_root) / name
                if candidate.exists():
                    return candidate.resolve()

        raise FileNotFoundError("vcpkg not found. Set VCPKG_ROOT or pass --vcpkg-root.")

    def _resolve_root(self, vcpkg_root: Optional[pathlib.Path]) -> pathlib.Path:
        if vcpkg_root:
            return vcpkg_root.resolve()

        env_root = os.environ.get("VCPKG_ROOT")
        if env_root:
            return pathlib.Path(env_root).resolve()

        # The executable normally lives at <vcpkg-root>/vcpkg.
        return self.exe.parent.resolve()

    def install(self, library: str, triplet: str) -> None:
        """Install a library for the given triplet."""
        spec = f"{library}:{triplet}"
        logger.info("vcpkg install %s", spec)
        try:
            run([str(self.exe), "install", spec])
        except subprocess.CalledProcessError as exc:
            output = (exc.stdout or "") + (exc.stderr or "")
            if "is only supported on" in output:
                raise UnsupportedPlatformError(f"{spec} is not supported on this platform") from exc
            raise

    def get_installed_version(self, library: str, triplet: str) -> str:
        """Return the installed version string (e.g. '3.0.7#1')."""
        result = run([str(self.exe), "list", f"{library}:{triplet}"])
        expected_prefix = f"{library}:{triplet}"

        for line in result.stdout.splitlines():
            line = line.strip()
            if not line or line.startswith("The following packages are"):
                continue

            parts = line.split()
            if len(parts) < 2:
                continue

            if parts[0] == expected_prefix:
                return parts[1]

        raise BuildError(f"could not determine installed version for {library}:{triplet}")

    def find_package_libs(self, library: str, triplet: str) -> List[pathlib.Path]:
        """Return static-library files (.lib/.a) owned by the given package."""
        # vcpkg records installed files in <root>/installed/vcpkg/info/<package>_<version>_<triplet>.list
        pattern = re.compile(re.escape(library) + r"_.*?_" + re.escape(triplet) + r"\.list$")
        list_files = []
        if self.info_dir.exists():
            list_files = [p for p in self.info_dir.iterdir() if pattern.match(p.name)]

        if not list_files:
            # The .list file is the only authoritative way to know which static
            # libraries belong to this package. vcpkg installs every package's
            # libs into the same shared <triplet>/lib/ directory, so a blind
            # scan of that directory would attribute other packages'
            # strings/functions to this library. Refuse to extract instead of
            # silently polluting the database, and surface the files we would
            # have wrongly included for diagnostics.
            candidate_files = self._find_all_static_libs(triplet)
            logger.error(
                "could not find vcpkg info .list for %s:%s; "
                "refusing to extract to avoid misattributing %d other-package "
                "library file(s): %s",
                library,
                triplet,
                len(candidate_files),
                ", ".join(p.name for p in candidate_files),
            )
            return []

        lib_paths: List[pathlib.Path] = []
        for list_file in list_files:
            for line in list_file.read_text().splitlines():
                line = line.strip()
                if not line:
                    continue
                if line.startswith(triplet + "/lib/"):
                    candidate = self.installed_dir / line
                    if candidate.suffix in (".lib", ".a"):
                        lib_paths.append(candidate)

        return sorted(set(lib_paths))

    def _find_all_static_libs(self, triplet: str) -> List[pathlib.Path]:
        lib_dir = self.installed_dir / triplet / "lib"
        if not lib_dir.exists():
            return []
        return sorted(p for p in lib_dir.iterdir() if p.suffix in (".lib", ".a"))


class JHExtractor:
    """Wrapper around the jh binary. Builds it from source if needed."""

    def __init__(
        self,
        jh_path: Optional[pathlib.Path] = None,
        lancelot_dir: Optional[pathlib.Path] = None,
    ):
        self.jh_path = self._resolve(jh_path, lancelot_dir)

    def _resolve(
        self,
        jh_path: Optional[pathlib.Path],
        lancelot_dir: Optional[pathlib.Path],
    ) -> pathlib.Path:
        if jh_path:
            path = pathlib.Path(jh_path).resolve()
            if not path.exists():
                raise FileNotFoundError(f"jh binary not found: {path}")
            return path

        env_path = os.environ.get("JH_PATH")
        if env_path:
            path = pathlib.Path(env_path).resolve()
            if path.exists():
                return path

        if lancelot_dir:
            return self._build(lancelot_dir)

        env_lancelot = os.environ.get("LANCELOT_DIR")
        if env_lancelot:
            return self._build(pathlib.Path(env_lancelot))

        exe = shutil.which("jh")
        if exe:
            return pathlib.Path(exe).resolve()

        raise FileNotFoundError("jh not found. Provide --jh-path, --lancelot-dir, or set JH_PATH.")

    def _build(self, lancelot_dir: pathlib.Path) -> pathlib.Path:
        logger.info("building jh from %s", lancelot_dir)
        run(
            ["cargo", "build", "--release", "-p", "lancelot-bin"],
            cwd=lancelot_dir,
        )
        exe = lancelot_dir / "target" / "release" / "jh"
        if sys.platform == "win32":
            exe = exe.with_suffix(".exe")
        if not exe.exists():
            raise FileNotFoundError(f"jh binary not found after build: {exe}")
        return exe.resolve()

    def extract(
        self,
        lib_path: pathlib.Path,
        library: str,
        version: str,
        triplet: str,
        compiler: str,
        profile: str,
    ) -> str:
        """Run jh on a single static library and return its JSONL output."""
        cmd = [
            str(self.jh_path),
            triplet,
            compiler,
            library,
            version,
            profile,
            str(lib_path),
        ]
        try:
            result = run(cmd)
        except subprocess.CalledProcessError as exc:
            logger.error(
                "jh failed for %s (%s): stdout=%r stderr=%r",
                library,
                lib_path.name,
                exc.stdout,
                exc.stderr,
            )
            raise
        return result.stdout


def serialize_entries(entries: List[dict]) -> str:
    """Render entries as canonical JSONL text (sorted, newline-terminated)."""
    lines = sorted(json.dumps(entry, ensure_ascii=False) for entry in entries)
    return "".join(line + "\n" for line in lines)


# Runner-specific vcpkg build/install/package paths embedded via __FILE__ macros.
_VCPKG_BUILD_PATH_RE = re.compile(r"(?:^|[\\/:])vcpkg[\\/](?:buildtrees|installed|packages)[\\/]", re.IGNORECASE)


def is_vcpkg_build_path(value: str) -> bool:
    """Return True if value contains a vcpkg buildtrees/installed/packages path."""
    return bool(_VCPKG_BUILD_PATH_RE.search(value))


class Converter:
    """Convert jh JSONL output into a gzip-compressed JSONL database."""

    def __init__(self, deduplicate: bool = True):
        self.deduplicate = deduplicate

    def parse(
        self,
        jh_text: str,
        library: str,
        version: str,
    ) -> ParseResult:
        """Parse jh JSONL into string entries and tally object/function counts in one pass.

        Only ``type == "string"`` rows are emitted (matching ``jh_to_oss.py``);
        function names are kept as metadata, not synthesized as standalone string
        entries. Runner-specific vcpkg build paths are skipped. Within-library
        dedup is applied to entries if enabled. Object and function counts
        reflect the raw (pre-dedup) input.
        """
        entries: List[dict] = []
        objects: Set[str] = set()
        function_names: Set[str] = set()

        for line in jh_text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                logger.warning("skipping malformed JSONL line: %s (%s)", line, exc)
                continue

            file_path = row.get("path")
            function_name = row.get("function")
            feat_type = row.get("type")
            value = row.get("value")

            if not function_name:
                continue

            objects.add(file_path)
            function_names.add(function_name)

            if feat_type == "string" and isinstance(value, str) and not is_vcpkg_build_path(value):
                entries.append(make_db_entry(value, library, version, file_path, function_name))

        if self.deduplicate:
            # Match loader semantics: one metadata object per unique string.
            seen: dict = {}
            for entry in entries:
                key = entry["string"]
                if key not in seen:
                    seen[key] = entry
            entries = list(seen.values())

        return ParseResult(
            entries=entries,
            num_objects=len(objects),
            num_functions=len(function_names),
        )

    def write(
        self,
        entries: List[dict],
        output_path: pathlib.Path,
    ) -> None:
        """Write entries to a gzip-compressed JSONL file, reproducibly."""
        output_path.parent.mkdir(parents=True, exist_ok=True)
        data = serialize_entries(entries).encode("utf-8")
        output_path.write_bytes(gzip.compress(data, compresslevel=9, mtime=0))


def build_library(
    library: str,
    config: BuildConfig,
    vcpkg: Vcpkg,
    jh: JHExtractor,
    converter: Converter,
) -> Tuple[LibraryMetrics, List[dict]]:
    """Parse a single library's strings. Returns metrics and the deduped entries.

    The returned entries are not yet written to disk; the caller is responsible
    for cross-library deduplication and final file emission.
    """
    start = time.time()
    metrics = LibraryMetrics(
        library=library,
        version="unknown",
        triplet=config.triplet,
    )
    entries: List[dict] = []

    try:
        vcpkg.install(library, config.triplet)
        version = vcpkg.get_installed_version(library, config.triplet)
        metrics.version = version

        lib_paths = vcpkg.find_package_libs(library, config.triplet)
        if not lib_paths:
            logger.info(
                "%s: no static libraries found for %s:%s (likely header-only); skipping extraction",
                library,
                library,
                config.triplet,
            )
        else:
            logger.info(
                "%s: found %d static library file(s): %s",
                library,
                len(lib_paths),
                ", ".join(str(p.name) for p in lib_paths),
            )

        all_jh_parts: List[str] = []
        for lib_path in lib_paths:
            logger.info("%s: extracting strings from %s", library, lib_path.name)
            jh_text = jh.extract(
                lib_path,
                library,
                version,
                config.triplet,
                config.compiler,
                config.profile,
            )
            all_jh_parts.append(jh_text)

        combined_jh_text = "\n".join(all_jh_parts)
        result = converter.parse(combined_jh_text, library, version)
        metrics.num_objects = result.num_objects
        metrics.num_functions = result.num_functions
        entries = result.entries
        metrics.num_raw_entries = len(entries)
    except UnsupportedPlatformError as exc:
        logger.warning("%s: skipping unsupported library (%s)", library, exc)
    except Exception as exc:
        logger.exception("%s: build failed", library)
        metrics.error = f"{type(exc).__name__}: {exc}"
    finally:
        metrics.duration_seconds = time.time() - start

    return metrics, entries


def load_existing_entries(path: pathlib.Path) -> List[dict]:
    """Load entries from an existing OSS database .jsonl.gz.

    Returns an empty list if the file is missing, empty, unreadable, or does
    not contain entries in the expected schema. New keys are silently dropped;
    missing keys are filled with None so the entries can be merged uniformly.
    """
    if not path.exists():
        return []
    try:
        raw = gzip.decompress(path.read_bytes())
    except (OSError, gzip.BadGzipFile, EOFError) as exc:
        logger.warning("could not read existing database %s: %s", path, exc)
        return []

    entries: List[dict] = []
    for line in raw.split(b"\n"):
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            logger.warning("skipping malformed line in %s: %s", path, exc)
            continue
        if not isinstance(row, dict) or "string" not in row:
            continue
        string = row.get("string")
        if not isinstance(string, str):
            continue
        library_name = row.get("library_name")
        library_version = row.get("library_version")
        file_path = row.get("file_path")
        function_name = row.get("function_name")
        line_number = row.get("line_number")
        entries.append(
            make_db_entry(
                string,
                library_name if isinstance(library_name, str) else None,
                library_version if isinstance(library_version, str) else None,
                file_path if isinstance(file_path, str) else None,
                function_name if isinstance(function_name, str) else None,
                line_number if isinstance(line_number, int) else None,
            )
        )
    return entries


def merge_entries(
    new_entries: List[dict],
    existing_entries: List[dict],
    deduplicate: bool,
) -> List[dict]:
    """Combine new and existing entries, with new taking precedence on conflict.

    When ``deduplicate`` is true the result contains at most one entry per
    unique string value; otherwise the lists are concatenated as-is.
    """
    if not new_entries:
        return list(existing_entries)
    if not existing_entries:
        return list(new_entries)
    if not deduplicate:
        return list(existing_entries) + list(new_entries)

    seen: Dict[str, dict] = {}
    # Iterate new first so that freshly-built entries win on string collisions,
    # which is the right behavior when the underlying library version changes.
    for entry in list(new_entries) + list(existing_entries):
        key = entry["string"]
        if key not in seen:
            seen[key] = entry
    return list(seen.values())


_DENY_UNESCAPES = {"\\": "\\", "t": "\t", "n": "\n", "r": "\r", "#": "#"}


def _unescape_deny_line(line: str) -> str:
    out: List[str] = []
    i = 0
    while i < len(line):
        c = line[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        code = line[i + 1 : i + 2]
        if code in _DENY_UNESCAPES:
            out.append(_DENY_UNESCAPES[code])
            i += 2
        elif code == "x" and re.fullmatch(r"[0-9a-fA-F]{2}", line[i + 2 : i + 4]):
            out.append(chr(int(line[i + 2 : i + 4], 16)))
            i += 4
        else:
            raise ValueError(f"unknown escape sequence {line[i:i + 4]!r}")
    return "".join(out)


def parse_deny_list(text: str) -> List[str]:
    """Parse the text of a deny list into its strings.

    A line that starts with ``#`` is a comment and an empty line is ignored.
    Each other line is one string. ``\\\\``, ``\\t``, ``\\n``, ``\\r``,
    ``\\xNN`` and ``\\#`` (for a leading ``#``) stand for characters that a
    line cannot hold. Trailing whitespace is an error, because editors remove
    it silently: write ``\\x20`` instead.

    Raises:
        ValueError: if a line has trailing whitespace or an unknown escape sequence.
    """
    strings: List[str] = []
    for number, line in enumerate(text.split("\n"), start=1):
        line = line.removesuffix("\r")
        if not line or line.startswith("#"):
            continue
        if line != line.rstrip(" \t"):
            raise ValueError(f"line {number}: trailing whitespace, write it as \\x20 or \\t")
        try:
            strings.append(_unescape_deny_line(line))
        except ValueError as exc:
            raise ValueError(f"line {number}: {exc}") from exc
    return strings


def escape_deny_string(string: str) -> str:
    """Render a string as one deny list line that `parse_deny_list` reads back as the same string.

    Raises:
        ValueError: if the string is empty, because an empty line is not a string.
    """
    if not string:
        raise ValueError("a deny list cannot hold the empty string")
    out: List[str] = []
    for c in string:
        if c == "\\":
            out.append("\\\\")
        elif c == "\t":
            out.append("\\t")
        elif c == "\n":
            out.append("\\n")
        elif c == "\r":
            out.append("\\r")
        elif ord(c) < 0x20 or ord(c) == 0x7F:
            out.append(f"\\x{ord(c):02x}")
        else:
            out.append(c)
    line = "".join(out)
    if line.startswith("#"):
        line = "\\" + line
    kept = line.rstrip(" ")
    return kept + "\\x20" * (len(line) - len(kept))


def load_deny_lists(deny_dir: pathlib.Path) -> Dict[str, Set[str]]:
    """Read the deny list of each database: ``<deny_dir>/<database>.txt``. A missing directory has none.

    Raises:
        BuildError: if a deny list cannot be parsed.
    """
    lists: Dict[str, Set[str]] = {}
    for path in sorted(deny_dir.glob("*.txt")):
        try:
            lists[path.stem] = set(parse_deny_list(path.read_text(encoding="utf-8")))
        except ValueError as exc:
            raise BuildError(f"{path}: {exc}") from exc
    return lists


@dataclass
class FilterResult:
    databases: Dict[str, List[dict]]
    num_denied: Dict[str, int]


def filter_databases(databases: Dict[str, List[dict]], deny: Dict[str, Set[str]]) -> FilterResult:
    """Remove the strings of each database's deny list from that database.

    Raises:
        BuildError: if a deny list has no database.
    """
    unknown = sorted(set(deny) - set(databases))
    if unknown:
        raise BuildError(f"deny lists without a database: {', '.join(unknown)}")
    filtered: Dict[str, List[dict]] = {}
    num_denied: Dict[str, int] = {}
    for name, entries in databases.items():
        denied = deny.get(name, set())
        filtered[name] = [entry for entry in entries if entry["string"] not in denied]
        if len(filtered[name]) != len(entries):
            num_denied[name] = len(entries) - len(filtered[name])
    return FilterResult(filtered, num_denied)


def find_shared_strings(databases: Dict[str, List[dict]]) -> Dict[str, Dict[str, Tuple[str, ...]]]:
    """Find, for each database, its strings that other databases also hold, with those other databases."""
    holders: Dict[str, Set[str]] = {}
    for name, entries in databases.items():
        for entry in entries:
            holders.setdefault(entry["string"], set()).add(name)
    shared: Dict[str, Dict[str, Tuple[str, ...]]] = {}
    for name, entries in databases.items():
        for entry in entries:
            others = tuple(sorted(holders[entry["string"]] - {name}))
            if others:
                shared.setdefault(name, {})[entry["string"]] = others
    return shared


def render_shared_deny_block(shared: Dict[str, Tuple[str, ...]]) -> str:
    """Render deny list lines for shared strings, grouped under a comment such as ``# also in curl, openssl``."""
    groups: Dict[Tuple[str, ...], List[str]] = {}
    for string, others in shared.items():
        groups.setdefault(others, []).append(string)
    lines: List[str] = []
    for others, strings in sorted(groups.items(), key=lambda group: (len(group[0]), group[0])):
        lines += ["", f"# also in {', '.join(others)}"]
        lines += [escape_deny_string(string) for string in sorted(strings)]
    return "\n".join(lines) + "\n"


def render_deny_list_header(name: str) -> str:
    return (
        f"# Strings of {name}.jsonl.gz that do not show that the library is in a program.\n"
        "#\n"
        "# build_oss_db.py removes them from the database. Format: see\n"
        '# floss/tags/data/oss/readme.md, section "Deny lists".\n'
    )


def warn_shared_strings(databases: Dict[str, List[dict]], max_examples: int = 5) -> Dict[str, int]:
    """Log a warning for each database whose strings other databases also hold. Returns the counts by database."""
    shared = find_shared_strings(databases)
    for name, strings in sorted(shared.items()):
        examples = ", ".join(
            f"{string!r} ({', '.join(others)})" for string, others in sorted(strings.items())[:max_examples]
        )
        logger.warning("%s: %d strings that other databases also hold, e.g. %s", name, len(strings), examples)
    if shared:
        logger.warning("run build_oss_db.py --add-shared to add them to the deny lists for review")
    return {name: len(strings) for name, strings in shared.items()}


# Max +/-/~ lines per library in the CI log summary (build_diff.txt).
DIFF_MAX_LINES_PER_LIBRARY = 100
# Shorter per-library cap for the PR description body.
DIFF_PR_MAX_LINES_PER_LIBRARY = 20
# Cap individual string values so one long entry does not dominate the diff.
DIFF_STRING_MAX_LEN = 120
# GitHub rejects PR bodies over 65536 codepoints ("Body is too long"). Leave
# headroom for the workflow's static header and a truncation footer.
DIFF_PR_MAX_CHARS = 60_000
# Fields compared when deciding whether an existing string's metadata changed.
_DIFF_META_FIELDS = ("library_version", "file_path", "function_name", "line_number")


def _escape_diff_string(value: Optional[str]) -> str:
    """Make a string safe/readable for a single-line text diff.

    Backticks are separated so string values cannot close markdown code fences.
    """
    if value is None:
        return ""
    text = (
        value.replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
        .replace("```", "` ` `")
    )
    if len(text) > DIFF_STRING_MAX_LEN:
        return text[: DIFF_STRING_MAX_LEN - 3] + "..."
    return text


def _format_meta_value(value: object) -> str:
    if value is None:
        return ""
    return _escape_diff_string(str(value))


def _format_meta_delta(old: dict, new: dict) -> str:
    """Return a short 'field: old -> new' summary for changed metadata fields."""
    parts: List[str] = []
    for field in _DIFF_META_FIELDS:
        old_val, new_val = old.get(field), new.get(field)
        if old_val != new_val:
            parts.append(f"{field}: {_format_meta_value(old_val)} -> {_format_meta_value(new_val)}")
    return "; ".join(parts)


@dataclass
class LibraryDiff:
    """Text-diff summary for one library's database rewrite."""

    library: str
    old_count: int
    new_count: int
    added: List[dict]
    removed: List[dict]
    changed: List[Tuple[dict, dict]]  # (old_entry, new_entry)

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.changed)

    def header_line(self) -> str:
        return (
            f"## {self.library}  "
            f"(entries: {self.old_count} -> {self.new_count}; "
            f"+{len(self.added)} -{len(self.removed)} ~{len(self.changed)})"
        )

    def body_lines(self) -> List[str]:
        lines: List[str] = []
        # Sort for stable, reviewable output.
        for entry in sorted(self.added, key=lambda e: e.get("string") or ""):
            lines.append(f"+ {_escape_diff_string(entry.get('string'))}")
        for entry in sorted(self.removed, key=lambda e: e.get("string") or ""):
            lines.append(f"- {_escape_diff_string(entry.get('string'))}")
        for old, new in sorted(self.changed, key=lambda pair: pair[0].get("string") or ""):
            delta = _format_meta_delta(old, new)
            lines.append(f"~ {_escape_diff_string(old.get('string'))}  ({delta})")
        return lines


def diff_library_entries(library: str, old_entries: List[dict], new_entries: List[dict]) -> LibraryDiff:
    """Compare two entry lists for one library and return a structured diff.

    Entries are keyed by their ``string`` value (matching merge/dedup
    semantics). Added/removed strings get ``+``/``-`` lines; same string with
    different metadata gets a ``~`` line.
    """
    old_by_string: Dict[str, dict] = {}
    for entry in old_entries:
        key = entry.get("string")
        if key is not None and key not in old_by_string:
            old_by_string[key] = entry

    new_by_string: Dict[str, dict] = {}
    for entry in new_entries:
        key = entry.get("string")
        if key is not None and key not in new_by_string:
            new_by_string[key] = entry

    old_keys = set(old_by_string)
    new_keys = set(new_by_string)

    added = [new_by_string[k] for k in new_keys - old_keys]
    removed = [old_by_string[k] for k in old_keys - new_keys]
    changed: List[Tuple[dict, dict]] = []
    for key in old_keys & new_keys:
        old, new = old_by_string[key], new_by_string[key]
        if any(old.get(field) != new.get(field) for field in _DIFF_META_FIELDS):
            changed.append((old, new))

    return LibraryDiff(
        library=library,
        old_count=len(old_entries),
        new_count=len(new_entries),
        added=added,
        removed=removed,
        changed=changed,
    )


def _truncated_body_lines(body: List[str], max_lines: int, library: str) -> List[str]:
    """Keep at most ``max_lines`` change lines; append a truncation note if needed."""
    if len(body) <= max_lines:
        return body
    omitted = len(body) - max_lines
    return body[:max_lines] + [f"... truncated ({omitted} more line(s) omitted for {library})"]


def format_build_diff(
    library_diffs: List[LibraryDiff],
    max_lines_per_library: int = DIFF_MAX_LINES_PER_LIBRARY,
) -> str:
    """Render library diffs as a plain-text report, truncated per library.

    Each library section keeps its header plus at most ``max_lines_per_library``
    change lines (``+``/``-``/``~``). A trailing note is added when a library's
    body is cut off. Intended for the capped CI log summary (``build_diff.txt``).
    """
    if max_lines_per_library < 1:
        return ""

    if not library_diffs:
        return "No libraries were rebuilt.\n"

    changed = [d for d in library_diffs if d.has_changes]
    if not changed:
        return "No entry-level changes detected.\n"

    lines: List[str] = [
        "OSS string database entry-level diff",
        f"(libraries with changes: {len(changed)}/{len(library_diffs)})",
        "",
    ]
    for diff in changed:
        lines.append(diff.header_line())
        lines.extend(_truncated_body_lines(diff.body_lines(), max_lines_per_library, diff.library))
        lines.append("")

    # Drop trailing blank line.
    while lines and lines[-1] == "":
        lines.pop()

    return "\n".join(lines) + "\n"


def _omission_footer(omitted: List[str]) -> str:
    """Short note listing libraries dropped to stay under the PR body size cap."""
    if not omitted:
        return ""
    if len(omitted) <= 10:
        names = ", ".join(omitted)
    else:
        names = ", ".join(omitted[:8]) + f", ... (+{len(omitted) - 8} more)"
    return (
        f"\n... omitted {len(omitted)} more libraries with changes ({names}).\n"
        "See `build_diff.txt` in the workflow logs for the capped CI summary.\n"
    )


def _clip_to_max_chars(text: str, max_chars: int) -> str:
    """Hard-cap ``text`` at ``max_chars``, appending a short notice if clipped."""
    if max_chars < 1:
        return ""
    if len(text) <= max_chars:
        return text
    notice = "\n... truncated to stay under GitHub's PR body length limit.\n"
    if len(notice) >= max_chars:
        return notice[:max_chars]

    limit = max_chars - len(notice)
    truncated = text[:limit]
    fence = "```"  # Markdown fenced code-block delimiter.
    if truncated.count(fence) % 2:
        closing_fence = "\n" + fence
        if limit >= len(closing_fence):
            truncated = text[: limit - len(closing_fence)].rstrip() + closing_fence
        else:
            # A closing fence does not fit; omit the unmatched opening fence.
            truncated = truncated[: truncated.rfind(fence)]
    return truncated.rstrip() + notice


def format_build_diff_markdown(
    library_diffs: List[LibraryDiff],
    max_lines_per_library: int = DIFF_PR_MAX_LINES_PER_LIBRARY,
    max_chars: int = DIFF_PR_MAX_CHARS,
) -> str:
    """Render library diffs as markdown for a GitHub PR description.

    Each library gets a ``##`` heading outside its own fenced diff code block
    that contains only the ``+``/``-``/``~`` change lines (truncated per library).

    The whole report is also capped at ``max_chars`` so the PR body stays under
    GitHub's 65536-character limit (with headroom for the workflow header).
    Libraries that do not fit are summarized in a trailing note; the capped CI
    log summary remains in ``build_diff.txt`` / workflow logs.
    """
    if max_lines_per_library < 1 or max_chars < 1:
        return ""

    if not library_diffs:
        return "No libraries were rebuilt.\n"

    changed = [d for d in library_diffs if d.has_changes]
    if not changed:
        return "No entry-level changes detected.\n"

    sections: List[str] = []
    omitted: List[str] = []

    for i, diff in enumerate(changed):
        body = _truncated_body_lines(diff.body_lines(), max_lines_per_library, diff.library)
        # Heading outside the fence; only +/-/~ (and optional truncation note) inside.
        section = "\n".join(
            [
                f"## {diff.library}",
                "",
                f"entries: {diff.old_count} -> {diff.new_count}; "
                f"+{len(diff.added)} -{len(diff.removed)} ~{len(diff.changed)}",
                "",
                "```diff",
                *body,
                "```",
                "",
            ]
        )
        remaining = [d.library for d in changed[i + 1 :]]
        footer = _omission_footer(remaining)
        candidate_text = "\n".join([*sections, section]).rstrip() + "\n" + footer
        if len(candidate_text) > max_chars:
            if sections:
                omitted = [d.library for d in changed[i:]]
                break
            # First section alone may still exceed the cap; hard-cut it.
            section_budget = max_chars - len(footer) if footer else max_chars
            cut = _clip_to_max_chars(section, max(1, section_budget))
            sections.append(cut if cut.endswith("\n") else cut + "\n")
            omitted = list(remaining)
            break
        sections.append(section)

    text = "\n".join(sections).rstrip() + "\n"
    if omitted:
        text += _omission_footer(omitted)
    return _clip_to_max_chars(text, max_chars)


def write_library_database(
    metrics: LibraryMetrics,
    entries: List[dict],
    output_dir: pathlib.Path,
    converter: Converter,
    existing_entries: List[dict],
) -> LibraryMetrics:
    """Write the per-library JSONL.gz and update metrics. Returns metrics."""
    write_database(metrics.library, entries, output_dir / f"{metrics.library}.jsonl.gz", converter, existing_entries)
    metrics.total_entries = len(entries)
    return metrics


def write_database(
    name: str,
    entries: List[dict],
    output_path: pathlib.Path,
    converter: Converter,
    existing_entries: List[dict],
) -> None:
    """Write one database file, or remove it when it has no entries.

    Leaves the file untouched when ``existing_entries`` has the same canonical
    content, so a rebuild with no changes produces no git diff.
    """
    if not entries:
        if output_path.exists():
            output_path.unlink()
        logger.info("%s: removed empty database %s", name, output_path)
    elif serialize_entries(existing_entries) == serialize_entries(entries):
        logger.info("%s: no entry changes; leaving %s untouched (%d entries)", name, output_path, len(entries))
    else:
        converter.write(entries, output_path)
        logger.info("%s: wrote %s (%d entries)", name, output_path, len(entries))


def _database_name(path: pathlib.Path) -> str:
    # path.name looks like "<lib>.jsonl.gz"; Path.stem would only strip ".gz".
    suffix = ".jsonl.gz"
    if path.name.endswith(suffix):
        return path.name[: -len(suffix)]
    return path.stem


def run_add_shared(config: BuildConfig) -> int:
    """Add the strings that two or more databases hold, after the deny lists, to the deny lists. Changes no database.

    Raises:
        BuildError: if a deny list cannot be parsed or has no database.
    """
    paths = {_database_name(path): path for path in sorted(config.output_dir.glob("*.jsonl.gz"))}
    for path in config.extra_databases:
        if _database_name(path) in paths:
            raise BuildError(f"two databases have the name {_database_name(path)}")
        paths[_database_name(path)] = path
    databases = {name: load_existing_entries(path) for name, path in paths.items()}
    filtered = filter_databases(databases, load_deny_lists(config.deny_dir))
    config.deny_dir.mkdir(parents=True, exist_ok=True)
    for name, strings in sorted(find_shared_strings(filtered.databases).items()):
        deny_path = config.deny_dir / f"{name}.txt"
        text = deny_path.read_text(encoding="utf-8") if deny_path.exists() else render_deny_list_header(name)
        deny_path.write_text(text + render_shared_deny_block(strings), encoding="utf-8")
        logger.info("%s: added %d shared strings to %s", name, len(strings), deny_path)
    return 0


def run_filter(config: BuildConfig, converter: Converter) -> int:
    """Apply the filters to the existing databases, without a build."""
    config.output_dir.mkdir(parents=True, exist_ok=True)
    write_databases(config, converter, [], {})
    return 0


def write_databases(
    config: BuildConfig,
    converter: Converter,
    metrics: List[LibraryMetrics],
    per_library_new: Dict[str, List[dict]],
) -> None:
    """Merge the new entries into the existing databases, apply the deny lists, and write the changed databases.

    Raises:
        BuildError: if a deny list cannot be parsed or has no database, or if two databases have the same name.
    """
    # Discover all existing .jsonl.gz databases in the output directory. These
    # include libraries we are rebuilding (whose fresh entries will be merged
    # in) and libraries we are leaving alone.
    existing_files = sorted(config.output_dir.glob("*.jsonl.gz"))

    # Snapshot pre-merge contents for rebuilt libraries so we can emit a
    # human-readable text diff after writing (gzipped JSONL is opaque in PRs).
    existing_by_lib: Dict[str, List[dict]] = {}
    merged: Dict[str, List[dict]] = {}
    for path in existing_files:
        lib = _database_name(path)
        existing = load_existing_entries(path)
        existing_by_lib[lib] = existing
        if lib in per_library_new:
            merged[lib] = merge_entries(per_library_new[lib], existing, config.deduplicate)
        elif existing:
            merged[lib] = existing

    # Libraries being built for the first time (no pre-existing file).
    for lib, new_entries in per_library_new.items():
        if lib not in merged:
            merged[lib] = list(new_entries)

    # The extra databases (such as the MSVC CRT) are not built here, but the
    # filters cover them too.
    extra_paths: Dict[str, pathlib.Path] = {}
    for path in config.extra_databases:
        name = _database_name(path)
        if name in merged or name in extra_paths:
            raise BuildError(f"two databases have the name {name}")
        extra_paths[name] = path
        existing_by_lib[name] = load_existing_entries(path)
        merged[name] = existing_by_lib[name]

    filtered = filter_databases(merged, load_deny_lists(config.deny_dir))
    for name, count in sorted(filtered.num_denied.items()):
        logger.info("%s: removed %d denied strings", name, count)
    num_shared = warn_shared_strings(filtered.databases)

    # Write rebuilt libraries, update their metrics, and collect entry diffs.
    library_diffs: List[LibraryDiff] = []
    for metric in metrics:
        if metric.error:
            logger.warning("%s: skipping database write due to build error", metric.library)
            continue
        entries = filtered.databases.get(metric.library, [])
        old_entries = existing_by_lib.get(metric.library, [])
        library_diffs.append(diff_library_entries(metric.library, old_entries, entries))
        write_library_database(metric, entries, config.output_dir, converter, existing_entries=old_entries)

    # A database that was not rebuilt changes when the filters remove strings from it.
    built = {metric.library for metric in metrics}
    for name in sorted(set(merged) - built):
        entries = filtered.databases[name]
        old_entries = existing_by_lib.get(name, [])
        if serialize_entries(entries) == serialize_entries(old_entries):
            continue
        library_diffs.append(diff_library_entries(name, old_entries, entries))
        path = extra_paths.get(name, config.output_dir / f"{name}.jsonl.gz")
        write_database(name, entries, path, converter, old_entries)

    summary = {
        "triplet": config.triplet,
        "compiler": config.compiler,
        "profile": config.profile,
        "libraries": [m.as_dict() for m in metrics],
        "successful": sum(1 for m in metrics if not m.error),
        "failed": sum(1 for m in metrics if m.error),
        "num_denied": filtered.num_denied,
        "num_shared": num_shared,
    }

    metrics_path = config.output_dir / "build_metrics.json"
    metrics_path.write_text(json.dumps(summary, indent=2))
    logger.info("wrote metrics to %s", metrics_path)

    # Capped CI log summary (up to 100 change lines per library).
    diff_text = format_build_diff(library_diffs, max_lines_per_library=DIFF_MAX_LINES_PER_LIBRARY)
    diff_path = config.output_dir / "build_diff.txt"
    diff_path.write_text(diff_text, encoding="utf-8")
    logger.info("wrote entry-level diff to %s", diff_path)

    # Markdown report for the GitHub PR description: ## heading per library,
    # each with its own ```diff fence (20 change lines per library).
    pr_diff_text = format_build_diff_markdown(library_diffs, max_lines_per_library=DIFF_PR_MAX_LINES_PER_LIBRARY)
    pr_diff_path = config.output_dir / "build_diff_pr.txt"
    pr_diff_path.write_text(pr_diff_text, encoding="utf-8")
    logger.info("wrote PR entry-level diff to %s", pr_diff_path)

    # Log a short preview so local/CI logs also surface the change.
    for line in pr_diff_text.splitlines()[:30]:
        logger.info("diff: %s", line)
    if pr_diff_text.count("\n") > 30:
        logger.info("diff: ... (see %s / %s for full reports)", diff_path, pr_diff_path)


def run_build(
    config: BuildConfig,
    vcpkg: Vcpkg,
    jh: JHExtractor,
    converter: Converter,
    build_library_fn: Callable[
        [str, BuildConfig, Vcpkg, JHExtractor, Converter], Tuple[LibraryMetrics, List[dict]]
    ] = build_library,
) -> int:
    """Build and write databases for the configured libraries.

    This is split out from `main()` so tests can inject fakes directly without
    monkeypatching module globals.
    """
    config.output_dir.mkdir(parents=True, exist_ok=True)

    metrics: List[LibraryMetrics] = []
    per_library_new: Dict[str, List[dict]] = {}
    failed = False
    for library in config.libraries:
        metric, entries = build_library_fn(library, config, vcpkg, jh, converter)
        metrics.append(metric)
        # Even on error, preserve any partial entries so they aren't lost.
        per_library_new[library] = entries
        if metric.error:
            failed = True
            if not config.continue_on_error:
                break

    write_databases(config, converter, metrics, per_library_new)

    if failed:
        successful = sum(1 for m in metrics if not m.error)
        if config.continue_on_error and successful > 0:
            # Partial success: --continue-on-error let us build some libraries.
            # The CI will pick up the updated databases and a follow-up run can
            # retry the failed ones.
            logger.warning(
                "%d/%d libraries failed; exiting 0 because --continue-on-error is set",
                failed,
                len(metrics),
            )
            return 0
        # Either --continue-on-error was not set, or every library failed. In
        # the latter case we cannot let the workflow step go green: nothing was
        # produced, so a missing build (broken vcpkg, wrong jh path, etc.)
        # would be silent.
        logger.error(
            "one or more libraries failed to build (failed=%d, total=%d)",
            failed,
            len(metrics),
        )
        return 1
    return 0


def load_config(path: pathlib.Path) -> dict:
    """Load build configuration from a JSON file."""
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise ValueError(f"config file {path} must contain a JSON object")
    return data


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    # First pass: figure out if a config file was provided.
    pre_parser = argparse.ArgumentParser(add_help=False)
    pre_parser.add_argument("--config", type=pathlib.Path, default=None)
    pre_args, _ = pre_parser.parse_known_args(argv)

    config: dict = {}
    if pre_args.config:
        config = load_config(pre_args.config)
    elif "CONFIG" in os.environ:
        config = load_config(pathlib.Path(os.environ["CONFIG"]))

    # Defaults are taken from (lowest to highest precedence):
    #   built-in constants < config file < environment variables < CLI args
    defaults = {
        "triplet": config.get("triplet"),
        "compiler": config.get("compiler"),
        "profile": config.get("profile"),
        "libraries": config.get("libraries"),
    }

    parser = argparse.ArgumentParser(
        description="Build OSS string databases from vcpkg libraries.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        parents=[pre_parser],
    )
    parser.set_defaults(**defaults)
    parser.add_argument(
        "--triplet",
        help="vcpkg triplet",
    )
    parser.add_argument(
        "--compiler",
        help="compiler label passed to jh",
    )
    parser.add_argument(
        "--profile",
        help="build profile label passed to jh",
    )
    parser.add_argument(
        "--libraries",
        nargs="+",
        help="libraries to build",
    )
    parser.add_argument(
        "--output-dir",
        type=pathlib.Path,
        default=data_root() / "oss",
        help="directory for generated .jsonl.gz files and metrics",
    )
    parser.add_argument(
        "--vcpkg-root",
        type=pathlib.Path,
        default=os.environ.get("VCPKG_ROOT", None),
        help="vcpkg installation root",
    )
    parser.add_argument(
        "--jh-path",
        type=pathlib.Path,
        default=os.environ.get("JH_PATH", None),
        help="path to an existing jh binary",
    )
    parser.add_argument(
        "--lancelot-dir",
        type=pathlib.Path,
        default=os.environ.get("LANCELOT_DIR", None),
        help="directory containing lancelot source; jh will be built if --jh-path is not given",
    )
    parser.add_argument(
        "--deny-dir",
        type=pathlib.Path,
        default=data_root() / "deny",
        help="directory of the deny lists, one <database>.txt per database",
    )
    parser.add_argument(
        "--extra-database",
        type=pathlib.Path,
        action="append",
        dest="extra_databases",
        default=None,
        help="database outside --output-dir that the filters also cover (repeat for more); "
        "default: the MSVC CRT database",
    )
    parser.add_argument(
        "--filter-only",
        action="store_true",
        help="build nothing; apply the deny lists to the existing databases",
    )
    parser.add_argument(
        "--add-shared",
        action="store_true",
        help="build nothing; add the strings that two or more databases hold to the deny lists, for review",
    )
    parser.add_argument(
        "--no-deduplicate",
        action="store_true",
        help="emit one JSON object per JSONL row instead of one per unique string",
    )
    parser.add_argument(
        "--continue-on-error",
        action="store_true",
        help="continue building remaining libraries if one fails and exit successfully",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("LOG_LEVEL", "INFO"),
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="logging level",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    logging.getLogger().setLevel(args.log_level.upper())

    config = BuildConfig(
        triplet=args.triplet,
        compiler=args.compiler,
        profile=args.profile,
        libraries=[lib.strip() for lib in args.libraries or [] if lib.strip()],
        output_dir=args.output_dir.resolve(),
        vcpkg_root=args.vcpkg_root.resolve() if args.vcpkg_root else None,
        jh_path=args.jh_path.resolve() if args.jh_path else None,
        lancelot_dir=args.lancelot_dir.resolve() if args.lancelot_dir else None,
        deny_dir=args.deny_dir.resolve(),
        extra_databases=tuple(
            p.resolve() for p in (args.extra_databases or [data_root() / "crt" / "msvc_v143.jsonl.gz"])
        ),
        deduplicate=not args.no_deduplicate,
        continue_on_error=args.continue_on_error,
    )

    logger.info("configuration: %s", config)

    converter = Converter(deduplicate=config.deduplicate)
    if args.add_shared:
        return run_add_shared(config)
    if args.filter_only:
        return run_filter(config, converter)

    vcpkg = Vcpkg(config.vcpkg_root)
    jh = JHExtractor(config.jh_path, config.lancelot_dir)

    return run_build(config, vcpkg, jh, converter)


if __name__ == "__main__":
    sys.exit(main())
