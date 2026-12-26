# Copyright 2017 Google LLC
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


import os
from pathlib import Path

import yaml
import pytest
import viv_utils

import floss.cache
from floss.const import MIN_STRING_LENGTH
from floss.identify import (
    get_function_fvas,
    get_top_functions,
    get_functions_with_tightloops,
    find_decoding_function_features,
)
from floss.pipeline import load_vw, select_functions, is_save_workspace_enabled


@pytest.fixture(autouse=True)
def _isolate_analysis_cache(tmp_path, monkeypatch):
    """point the analysis cache at a throwaway directory per test so tests never
    touch the real platform cache, and make caching deterministic."""
    monkeypatch.setenv(floss.cache.ENV_CACHE_DIR, str(tmp_path / "floss-cache"))
    monkeypatch.setenv(floss.cache.ENV_CACHE_ENABLE, "1")


def extract_strings(vw):
    """
    Deobfuscate strings from vivisect workspace
    """
    # import here to avoid circular import with floss.features (identify <-> features)
    import floss.stackstrings as stackstrings
    import floss.tightstrings as tightstrings
    import floss.string_decoder as string_decoder

    top_functions, decoding_function_features = identify_decoding_functions(vw)

    for s_decoded in string_decoder.decode_strings(
        vw, get_function_fvas(top_functions), MIN_STRING_LENGTH, disable_progress=True
    ):
        yield s_decoded.string

    tightloop_functions = get_functions_with_tightloops(decoding_function_features)
    tight_strings = tightstrings.extract_tightstrings(vw, tightloop_functions, MIN_STRING_LENGTH, disable_progress=True)
    tightstring_functions = {ts.function for ts in tight_strings}
    for s_tight in tight_strings:
        yield s_tight.string

    stackstring_functions = [fva for fva in decoding_function_features if fva not in tightstring_functions]
    for s_stack in stackstrings.extract_stackstrings(
        vw, stackstring_functions, MIN_STRING_LENGTH, disable_progress=True
    ):
        yield s_stack.string


def identify_decoding_functions(vw):
    selected_functions = select_functions(vw, None)
    decoding_function_features, _ = find_decoding_function_features(vw, selected_functions, disable_progress=True)
    top_functions = get_top_functions(decoding_function_features, 20)
    return top_functions, decoding_function_features


def pytest_collect_file(parent, file_path):
    if file_path.name == "test.yml":
        return YamlFile.from_parent(parent, path=file_path)


def pytest_addoption(parser):
    parser.addoption(
        "--max-runtime",
        action="store",
        default=30.0,
        type=float,
        help="Skip YAML test cases whose running time exceeds this value (in secs)",
    )


class YamlFile(pytest.File):
    def collect(self):
        spec = yaml.safe_load(self.path.open())
        test_dir = self.path.parent
        max_runtime = self.config.getoption("max_runtime")
        for platform, archs in spec["Output Files"].items():
            for arch, filename in archs.items():
                try:
                    runtime_raw = spec["FLOSS running time"]
                    runtime = float(runtime_raw.split(" ")[0])
                    if runtime > max_runtime:
                        # skip this test
                        continue
                except KeyError:
                    pass
                except ValueError:
                    pass
                filepath = test_dir / filename
                if filepath.exists():
                    yield FLOSSTest.from_parent(
                        self,
                        path=str(filepath),
                        platform=platform,
                        arch=arch,
                        filename=filename,
                        spec=spec,
                    )


class FLOSSTestError(Exception):
    def __init__(self, expected, got):
        self.expected = expected
        self.got = got


class FLOSSStringsNotExtracted(FLOSSTestError):
    pass


class FLOSSDecodingFunctionNotFound(Exception):
    pass


def _load_test_vw(test_path: str):
    return load_vw(Path(test_path), "auto", [], should_save_workspace=is_save_workspace_enabled())


class FLOSSTest(pytest.Item):
    def __init__(self, parent, path, platform, arch, filename, spec):
        name = "{name:s}::{platform:s}::{arch:s}".format(name=spec["Test Name"], platform=platform, arch=arch)
        super(FLOSSTest, self).__init__(name, parent)
        self.spec = spec
        self.platform = platform
        self.arch = arch
        self.filename = filename

    def _test_strings(self, test_path):
        expected_strings = set(self.spec["Decoded strings"])
        if not expected_strings:
            return

        arch = self.spec.get("Shellcode Architecture")
        if arch in ("i386", "amd64"):
            vw = viv_utils.getShellcodeWorkspaceFromFile(test_path, arch)
            found_strings = set(extract_strings(vw))
        else:
            vw = _load_test_vw(test_path)
            found_strings = set(extract_strings(vw))

        if not (expected_strings <= found_strings):
            raise FLOSSStringsNotExtracted(expected_strings, found_strings)

    def _test_detection(self, test_path):
        try:
            expected_functions = set(self.spec["Decoding routines"][self.platform][self.arch])
        except KeyError:
            expected_functions = set([])

        if not expected_functions:
            return

        vw = _load_test_vw(test_path)
        top_functions, _ = identify_decoding_functions(vw)
        found_functions = set(top_functions)

        if not (expected_functions <= found_functions):
            raise FLOSSDecodingFunctionNotFound(expected_functions, found_functions)

    def runtest(self):
        xfail = self.spec.get("Xfail", {})
        if "all" in xfail:
            pytest.xfail("unsupported test case (known issue)")

        if "{0.platform:s}-{0.arch:s}".format(self) in xfail:
            pytest.xfail("unsupported platform&arch test case (known issue)")

        spec_path = Path(self.location[0])
        test_dir = spec_path.parent
        test_path = test_dir / self.filename

        self._test_detection(str(test_path))
        self._test_strings(str(test_path))

    def reportinfo(self):
        return self.path, 0, "usecase: %s" % self.name

    def repr_failure(self, excinfo):  # type: ignore [override]
        if isinstance(excinfo.value, FLOSSStringsNotExtracted):
            expected = excinfo.value.expected
            got = excinfo.value.got
            return "\n".join(
                [
                    "FLOSS extraction failed:",
                    "   expected: %s" % str(expected),
                    "   got: %s" % str(got),
                    "   missing (expected-got): %s" % str(set(expected) - set(got)),
                    "   unexpected (got-expected): %s" % str(set(got) - set(expected)),
                ]
            )
