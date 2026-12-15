# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.


from types import SimpleNamespace

import pytest

from floss.language.utils import StructString
from floss.language.go.extract import find_string_blob_range

IMAGE_BASE = 0x400000
SECTION_RVA = 0x1000


def make_pe(section_data):
    section = SimpleNamespace(VirtualAddress=SECTION_RVA, get_data=lambda: section_data)
    return SimpleNamespace(
        OPTIONAL_HEADER=SimpleNamespace(ImageBase=IMAGE_BASE),
        get_section_by_rva=lambda rva: section,
        get_data=lambda rva, length: section_data[rva - SECTION_RVA :][:length],
    )


@pytest.mark.parametrize("prefix", [b"", b"header\x00\x00\x00\x00"], ids=["section-start", "after-nulls"])
@pytest.mark.parametrize("suffix", [b"", b"\x00\x00\x00\x00"], ids=["section-end", "before-nulls"])
def test_string_blob_range(prefix, suffix):
    words = [b"a", b"bb", b"ccc", b"dddd", b"eeeee"]
    data = prefix + b"".join(words) + suffix

    offset = len(prefix)
    struct_strings = []
    for word in words:
        struct_strings.append(StructString(address=IMAGE_BASE + SECTION_RVA + offset, length=len(word)))
        offset += len(word)

    start, end = find_string_blob_range(make_pe(data), struct_strings)

    blob = data[start - IMAGE_BASE - SECTION_RVA : end - IMAGE_BASE - SECTION_RVA]
    assert blob.strip(b"\x00") == b"".join(words)
