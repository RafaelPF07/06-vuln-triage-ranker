"""Tests for the CORE import resolver. They xfail until Rafael implements imports.py.

When a test starts passing, pytest reports it as XPASS. Once a whole file passes, delete its
xfail marker so a later regression shows up as a real failure.
"""

import pytest

from vulnrank.reachability.imports import collect_imports, resolve_relative

pytestmark = [pytest.mark.core, pytest.mark.xfail(reason="core: not implemented yet", strict=False)]


def targets(src: str, module: str = "pkg.mod", is_package: bool = False) -> dict[str, str]:
    mi = collect_imports(src, module, is_package)
    return {b.local_name: b.target for b in mi.bindings}


def test_plain_import() -> None:
    assert targets("import yaml") == {"yaml": "yaml"}


def test_import_alias() -> None:
    assert targets("import yaml as y") == {"y": "yaml"}


def test_dotted_import_binds_top_level() -> None:
    assert targets("import os.path") == {"os": "os"}


def test_dotted_import_alias_binds_full_path() -> None:
    assert targets("import PIL.ImageFont as IF") == {"IF": "PIL.ImageFont"}


def test_from_import_and_alias() -> None:
    assert targets("from yaml import load, dump as d") == {"load": "yaml.load", "d": "yaml.dump"}


def test_from_package_import_submodule() -> None:
    assert targets("from PIL import ImageFont") == {"ImageFont": "PIL.ImageFont"}


def test_relative_from_dot() -> None:
    assert targets("from . import config", module="sampleapp.cli") == {"config": "sampleapp.config"}


def test_relative_from_dot_module() -> None:
    got = targets("from .config import load_config", module="sampleapp.cli")
    assert got == {"load_config": "sampleapp.config.load_config"}


def test_relative_in_package_init() -> None:
    got = targets("from .config import load_config", module="sampleapp", is_package=True)
    assert got == {"load_config": "sampleapp.config.load_config"}


def test_resolve_relative_levels() -> None:
    assert resolve_relative("sampleapp.cli", False, 1, "config") == "sampleapp.config"
    assert resolve_relative("sampleapp", True, 1, "config") == "sampleapp.config"
    assert resolve_relative("sampleapp.legacy.banner", False, 2, None) == "sampleapp"
    with pytest.raises(ValueError):
        resolve_relative("sampleapp.cli", False, 3, "x")


def test_function_scope_recorded() -> None:
    mi = collect_imports("def f():\n    import yaml as y\n", "pkg.mod")
    (b,) = mi.bindings
    assert b.scope == "pkg.mod.f" and b.lineno == 2


def test_try_except_both_branches() -> None:
    src = "try:\n    import ujson as json\nexcept ImportError:\n    import json\n"
    mi = collect_imports(src, "m")
    assert {(b.local_name, b.target) for b in mi.bindings} == {("json", "ujson"), ("json", "json")}


def test_star_import_recorded() -> None:
    mi = collect_imports("from yaml import *", "m")
    assert mi.star_imports == [("yaml", 1)]


def test_dynamic_import_detected() -> None:
    src = "import importlib\nm = importlib.import_module(name)\nn = __import__('yaml')\n"
    mi = collect_imports(src, "m")
    assert {ln for ln, _ in mi.dynamic} == {2, 3}
    assert "yaml" in {b.target for b in mi.bindings}  # literal argument resolved


def test_imported_modules() -> None:
    mi = collect_imports("import yaml as y\nfrom PIL import ImageFont\nfrom os import *", "m")
    assert mi.imported_modules() >= {"yaml", "PIL.ImageFont", "os"}


def test_does_not_execute_code() -> None:
    # A side effect at import time must not run: collect_imports only parses.
    collect_imports("raise SystemExit('executed!')\nimport yaml", "m")
