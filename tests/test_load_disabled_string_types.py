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


"""Loading a results document drops the string types the user disabled, as a fresh run does."""

import json
from typing import Type, TypeVar

import pytest

import floss.main
import floss.render.json
from floss.results import (
    Strings,
    Analysis,
    Metadata,
    AddressType,
    StackString,
    TightString,
    ResultLayout,
    ResultString,
    StaticString,
    DecodedString,
    ResultDocument,
    StringEncoding,
)

StackStringT = TypeVar("StackStringT", bound=StackString)


def stack_string(cls: Type[StackStringT], string: str) -> StackStringT:
    return cls(
        function=0x401000,
        string=string,
        encoding=StringEncoding.ASCII,
        program_counter=0x401010,
        stack_pointer=0x1000,
        original_stack_pointer=0x1100,
        offset=0x20,
        frame_offset=0x20,
    )


@pytest.fixture
def results_file(tmp_path):
    layout = ResultLayout(
        name="pe",
        offset=0,
        length=0x1000,
        strings=[ResultString(string="kernel32.dll", offset=0x100, size=12, encoding="ascii")],
    )
    doc = ResultDocument(
        metadata=Metadata(file_path="sample.exe", min_length=4),
        analysis=Analysis(enable_layout=True, enable_tags=True),
        strings=Strings(
            static_strings=[StaticString(string="kernel32.dll", offset=0x100, encoding=StringEncoding.ASCII)],
            stack_strings=[stack_string(StackString, "stackstr")],
            tight_strings=[stack_string(TightString, "tightstr")],
            decoded_strings=[
                DecodedString(
                    address=0x2000,
                    address_type=AddressType.GLOBAL,
                    string="decodedstr",
                    encoding=StringEncoding.ASCII,
                    decoded_at=0x401020,
                    decoding_routine=0x401000,
                )
            ],
        ),
        layout=layout,
    )
    path = tmp_path / "results.json"
    path.write_text(floss.render.json.render(doc))
    return path


def load_as_json(capsys, path, *args):
    assert floss.main.main([str(path), "-j", *args]) == 0
    return json.loads(capsys.readouterr().out)


def test_load_drops_disabled_deobfuscated_string_types(capsys, results_file):
    out = load_as_json(capsys, results_file, "--no-string-type", "stack", "tight", "decoded")

    assert out["analysis"]["enable_decoded_strings"] is False
    assert out["strings"]["stack_strings"] == []
    assert out["strings"]["tight_strings"] == []
    assert out["strings"]["decoded_strings"] == []
    assert [s["string"] for s in out["strings"]["static_strings"]] == ["kernel32.dll"]
    assert out["layout"] is not None


def test_load_drops_static_strings_and_layout_when_static_is_disabled(capsys, results_file):
    out = load_as_json(capsys, results_file, "--no-string-type", "static")

    assert out["analysis"]["enable_static_strings"] is False
    assert out["strings"]["static_strings"] == []
    assert out["layout"] is None
    assert [s["string"] for s in out["strings"]["stack_strings"]] == ["stackstr"]
    assert [s["string"] for s in out["strings"]["decoded_strings"]] == ["decodedstr"]


def test_load_analyze_functions_omits_static_strings(capsys, results_file):
    # --analyze-functions does not show static strings, so a fresh run never extracts them
    out = load_as_json(capsys, results_file, "--analyze-functions", "0x401000")

    assert out["strings"]["static_strings"] == []
    assert out["layout"] is None
    assert [s["string"] for s in out["strings"]["stack_strings"]] == ["stackstr"]
