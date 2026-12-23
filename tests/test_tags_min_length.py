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


def _document_with_library_strings(long_count, short_count, tag="#msvc"):
    from floss.results import (
        Strings,
        Metadata,
        ResultLayout,
        ResultString,
        StaticString,
        ResultDocument,
        StringEncoding,
    )

    words = ["l" * 12 + str(i) for i in range(long_count)] + ["s" * 4 + str(i) for i in range(short_count)]
    layout_strings = [
        ResultString(string=w, offset=i, size=len(w), encoding="ascii", tags=[tag, "#common"])
        for i, w in enumerate(words)
    ]
    static_strings = [
        StaticString(string=w, offset=i, encoding=StringEncoding.ASCII, tags=[tag, "#common"])
        for i, w in enumerate(words)
    ]
    return ResultDocument(
        metadata=Metadata(file_path="x", min_length=4),
        strings=Strings(static_strings=static_strings),
        layout=ResultLayout(name="pe", offset=0, length=100, strings=layout_strings),
    )


def test_higher_min_length_drops_library_tag_that_falls_below_threshold():
    """A saved or cached document reused with a higher -n must tag like a fresh run at that -n."""
    from floss.results import filter_string_len

    doc = _document_with_library_strings(long_count=3, short_count=3)
    filter_string_len(doc, 10)
    assert doc.layout is not None
    assert [s.tags for s in doc.layout.strings] == [["#common"]] * 3
    assert [s.tags for s in doc.strings.static_strings] == [["#common"]] * 3


def test_higher_min_length_keeps_library_tag_above_threshold():
    from floss.results import filter_string_len

    doc = _document_with_library_strings(long_count=5, short_count=3)
    filter_string_len(doc, 10)
    assert doc.layout is not None
    assert all("#msvc" in s.tags for s in doc.layout.strings)
    assert all("#msvc" in s.tags for s in doc.strings.static_strings)


def test_same_min_length_leaves_tags_alone():
    from floss.results import filter_string_len

    doc = _document_with_library_strings(long_count=1, short_count=0)
    filter_string_len(doc, 4)
    assert doc.layout is not None
    assert doc.layout.strings[0].tags == ["#msvc", "#common"]
