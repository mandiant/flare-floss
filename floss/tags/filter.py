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

"""Visibility filters and false-positive library tag cleanup."""

from __future__ import annotations

import itertools
from typing import TYPE_CHECKING, Set, Dict, List, Literal, Iterable

from floss.results import ResultLayout, ResultString, ResultDocument
from floss.tags.oss import DEFAULT_FILENAMES

if TYPE_CHECKING:
    from floss.layout.base import Layout

Tag = str
TagRules = Dict[Tag, Literal["mute"] | Literal["highlight"] | Literal["default"] | Literal["hide"]]

# hack: assume the libname is embedded in the filename.
# otherwise, we don't have an easy way to recover the library tag names.
# the CRT database file (crt/msvc_v143.jsonl.gz) tags its strings as #msvc.
LIBRARY_TAGS = tuple(f"#{filename.partition('.')[0]}" for filename in DEFAULT_FILENAMES) + ("#msvc",)


def remove_false_positive_lib_strings(layout: "Layout"):
    from floss.layout.extract import collect_strings

    # list of references to all the tagged strings across the layout.
    # we can (carefully) manipulate the tags here.
    tagged_strings = collect_strings(layout)
    _remove_tags(tagged_strings, sparse_library_tags(tagged_strings))


# libraries (open source and the MSVC CRT) should have at least this many strings,
# or don't show their tag, since the couple hits are probably false positives.
#
# I picked 5 as a reasonable threshold.
# we could research what a better value is.
#
# also note that large binaries with many strings have
# a higher chance of false positives, even with this threshold.
# this is still a useful filter, though.
LIBRARY_TAG_MIN_STRINGS = 5


def sparse_library_tags(strings: Iterable) -> Set[Tag]:
    """Library tags that fewer than LIBRARY_TAG_MIN_STRINGS of the given strings carry."""
    counts: Dict[Tag, int] = {}
    for string in strings:
        for tagname in LIBRARY_TAGS:
            if tagname in string.tags:
                counts[tagname] = counts.get(tagname, 0) + 1
    return {tagname for tagname, count in counts.items() if count < LIBRARY_TAG_MIN_STRINGS}


def _remove_tags(strings: Iterable, tagnames: Set[Tag]) -> None:
    for string in strings:
        for tagname in tagnames:
            if tagname in string.tags:
                string.tags.remove(tagname)


def _layout_strings(layout: ResultLayout) -> List[ResultString]:
    ret = list(layout.strings)
    for child in layout.children:
        ret.extend(_layout_strings(child))
    return ret


def remove_false_positive_lib_strings_from_document(doc: ResultDocument) -> None:
    """Apply the library tag threshold again to a document whose strings were filtered.

    A saved or cached document reused with a higher --minimum-length has fewer
    strings than it was tagged with, so a library tag can now fall below the
    threshold that a fresh analysis at that length would apply.
    """
    layout_strings = _layout_strings(doc.layout) if doc.layout is not None else []
    # the fresh analysis counts the layout strings; without a layout, use the static strings
    sparse = sparse_library_tags(layout_strings or doc.strings.static_strings)
    _remove_tags(itertools.chain(layout_strings, doc.strings.static_strings), sparse)


def should_hide_string(s: ResultString, tag_rules: TagRules) -> bool:
    return any(tag_rules.get(tag) == "hide" for tag in s.tags)


def hide_strings_by_rules(layout: ResultLayout, tag_rules: TagRules) -> ResultLayout:
    """Return a new layout tree with hide-rule strings removed.

    Does not mutate ``layout`` or its children, so callers can render a
    filtered view without deep-copying the original result document.
    """
    return ResultLayout(
        name=layout.name,
        offset=layout.offset,
        length=layout.length,
        strings=[s for s in layout.strings if not should_hide_string(s, tag_rules)],
        children=[hide_strings_by_rules(child, tag_rules) for child in layout.children],
    )
