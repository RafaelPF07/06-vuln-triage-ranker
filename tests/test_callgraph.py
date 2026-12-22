"""Call graph, entry point and verdict rules on small inline projects (CORE, ADR-005)."""

from pathlib import Path

import pytest

from vulnrank.models import Reachability, ReachabilityResult, VulnerableSymbol
from vulnrank.reachability.analyze import analyze_advisory, find_paths
from vulnrank.reachability.callgraph import CallGraph, build_call_graph
from vulnrank.reachability.imports import project_imports
from vulnrank.reachability.project import index_project

pytestmark = pytest.mark.core


class Project:
    def __init__(self, root: Path, files: dict[str, str]) -> None:
        for name, source in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source, encoding="utf-8")
        self.index = index_project(root)
        self.imports = project_imports(self.index)
        self.graph: CallGraph = build_call_graph(self.index, self.imports)

    def edges(self, node: str) -> set[str]:
        return self.graph.edges.get(node, set())

    def verdict(self, package: str, *symbols: str) -> ReachabilityResult:
        return analyze_advisory(
            self.graph,
            self.imports,
            self.index.entry_points,
            (package,),
            [VulnerableSymbol(s) for s in symbols],
        )


def one(tmp_path: Path, source: str) -> Project:
    return Project(tmp_path, {"m.py": source})


MAIN = "\nif __name__ == '__main__':\n    main()\n"


# ---- resolving names ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        "import yaml\ndef f(x):\n    yaml.load(x)\n",
        "from yaml import load as ld\ndef f(x):\n    return ld(x)\n",
        "def f(x):\n    import yaml as y\n    y.load(x)\n",
        "import yaml\ndef f(xs):\n    return map(yaml.load, xs)\n",  # reference, not a call
        "import yaml\nparse = yaml.load\ndef f(x):\n    parse(x)\n",  # alias
        "import yaml\ndef f(x):\n    getattr(yaml, 'load')(x)\n",
        "from yaml import *\ndef f(x):\n    load(x)\n",
        "import yaml\ndef f(x):\n    yaml.load(x).get('k').strip()\n",
        "import yaml\ndef f(x):\n    return [yaml.load(i) for i in x]\n",
        "import yaml\ndef f(x, g=1):\n    return lambda: yaml.load(x)\n",
    ],
)
def test_ways_to_use_a_dependency_function(tmp_path: Path, source: str) -> None:
    hits = {e for e in one(tmp_path, source).edges("m.f") if e.startswith("yaml.load")}
    assert hits


def test_instance_methods_through_local_and_attribute(tmp_path: Path) -> None:
    p = one(
        tmp_path,
        "from ruamel.yaml import YAML\n"
        "def f(x):\n    y = YAML()\n    y.load(x)\n"
        "def g(x):\n    with YAML() as y:\n        y.dump(x)\n"
        "def h(y: YAML):\n    y.scan()\n"
        "class C:\n    def __init__(self):\n        self.y = YAML()\n"
        "    def go(self, x):\n        self.y.load(x)\n",
    )
    assert "ruamel.yaml.YAML.load" in p.edges("m.f")
    assert "ruamel.yaml.YAML.dump" in p.edges("m.g")
    assert "ruamel.yaml.YAML.scan" in p.edges("m.h")
    assert "ruamel.yaml.YAML.load" in p.edges("m.C.go")


def test_parameter_shadows_import_and_is_unresolved(tmp_path: Path) -> None:
    p = one(tmp_path, "import yaml\ndef f(yaml):\n    yaml.load(1)\n")
    assert p.edges("m.f") == set()
    assert ("m.f", 3, "call on unknown object: .load()") in p.graph.unresolved


def test_unresolved_runtime_features(tmp_path: Path) -> None:
    src = "import importlib\ndef f(o, n):\n    getattr(o, n)()\n    exec(n)\n    importlib.import_module(n)\n"
    reasons = {why for _, _, why in one(tmp_path, src).graph.unresolved}
    assert "getattr with computed name" in reasons
    assert "exec() of runtime code" in reasons
    assert any(r.startswith("dynamic import of computed name") for r in reasons)


def test_reexport_and_project_star_import(tmp_path: Path) -> None:
    p = Project(
        tmp_path,
        {
            "app/__init__.py": "from .compat import load\n",
            "app/compat.py": "from yaml import load, dump\n",
            "app/a.py": "from app import load\ndef f(x):\n    load(x)\n",
            "app/b.py": "from .compat import *\ndef f(x):\n    dump(x)\n",
        },
    )
    assert "yaml.load" in p.edges("app.a.f")
    assert "yaml.dump" in p.edges("app.b.f")
    assert {"app", "app.compat"} <= p.edges("app.b")  # importing runs both bodies


def test_cyclic_aliases_terminate(tmp_path: Path) -> None:
    p = Project(
        tmp_path,
        {
            "p/__init__.py": "",
            "p/a.py": "from p.b import x\nfrom p.b import *\ny = z\nz = y\nx.go()\n",
            "p/b.py": "from p.a import x\nfrom p.a import *\n",
        },
    )
    assert "p.b" in p.edges("p.a")


def test_self_referential_attributes_do_not_explode(tmp_path: Path) -> None:
    # Found in the evaluation: this shape made the resolver run for minutes.
    body = "".join(f"        self.{a} = self.{b}.{a}\n" for a in "abcd" for b in "abcd")
    p = one(tmp_path, f"class C:\n    def go(self):\n{body}        self.a.b.c.d.a()\n")
    assert p.edges("m.C") == {"m.C.go"}


# ---- classes ------------------------------------------------------------------------------


def test_self_super_and_inherited_calls(tmp_path: Path) -> None:
    p = one(
        tmp_path,
        "from lib import Base\n"
        "class A(Base):\n"
        "    def helper(self): pass\n"
        "    def run(self):\n        self.helper()\n        self.ext()\n        super().start()\n"
        "class B(A):\n    def go(self):\n        self.helper()\n",
    )
    assert {"m.A.helper", "lib.Base.ext", "lib.Base.start"} <= p.edges("m.A.run")
    assert "m.A.helper" in p.edges("m.B.go")
    assert {"m.A", "m.B.go"} <= p.edges("m.B")


def test_touching_a_class_reaches_all_methods(tmp_path: Path) -> None:
    src = (
        "import yaml\nclass C:\n    def go(self, x):\n        yaml.load(x)\n"
        "def main():\n    use(C())\ndef use(obj):\n    obj.go(1)\n" + MAIN
    )
    r = one(tmp_path, src).verdict("yaml", "yaml.load")
    assert r.status is Reachability.REACHABLE


def test_static_and_class_level_code(tmp_path: Path) -> None:
    p = one(
        tmp_path,
        "import yaml\nclass C(object, metaclass=type):\n    cfg = yaml.load('x')\n"
        "    @staticmethod\n    def s(a):\n        a.b()\n    class Meta:\n        pass\n",
    )
    assert "yaml.load" in p.edges("m")  # the class body runs at import time
    assert {"m.C.s", "m.C.Meta"} <= p.edges("m.C")


# ---- decorators, frameworks, entry points -------------------------------------------------


def test_registering_decorator_makes_handler_reachable(tmp_path: Path) -> None:
    src = (
        "import yaml\nfrom web import app\n"
        "@app.route('/')\ndef view(r):\n    yaml.load(r)\n"
        "@property\ndef unused():\n    yaml.dump(1)\n"
    )
    p = one(tmp_path, src)
    assert "m.view" in p.edges("m")
    assert "m.unused" not in p.edges("m")


def test_framework_project_treats_modules_and_external_subclasses_as_entries(
    tmp_path: Path,
) -> None:
    files = {
        "site/shop/__init__.py": "",
        "site/shop/views.py": "import yaml\nfrom django.views import View\n"
        "class V(View):\n    def get(self, r):\n        yaml.load(r)\n",
        "site/shop/dead.py": "import yaml\ndef never(x):\n    yaml.dump(x)\n",
    }
    p = Project(tmp_path, files)
    assert p.index.framework == "django"
    assert "shop.views" in p.index.entry_points  # import root is site/, not the repo root
    assert p.verdict("yaml", "yaml.load").status is Reachability.REACHABLE
    dead = p.verdict("yaml", "yaml.dump")
    assert dead.status is Reachability.IMPORTED
    assert any("no path from an entry point" in c for c in dead.caveats)
    assert dead.sites == [("site/shop/dead.py", 3)]


def test_dotted_string_reference_to_project_code(tmp_path: Path) -> None:
    p = Project(
        tmp_path,
        {
            "p/__init__.py": "",
            "p/settings.py": "HOOK = 'p.hooks.run'\n",
            "p/hooks.py": "def run():\n    pass\n",
        },
    )
    assert "p.hooks.run" in p.edges("p.settings")


def test_console_script_naming_a_reexport(tmp_path: Path) -> None:
    p = Project(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname='p'\n[project.scripts]\np = 'p:main'\n",
            "src/p/__init__.py": "from .cli import main\n",
            "src/p/cli.py": "import yaml\ndef main():\n    yaml.load('')\n",
        },
    )
    r = p.verdict("yaml", "yaml.load")
    assert r.paths[0] == ["p.main", "p.cli.main", "yaml.load"]


# ---- verdict rules ------------------------------------------------------------------------


def test_library_without_entry_point_is_unknown(tmp_path: Path) -> None:
    r = one(tmp_path, "import yaml\ndef f(x):\n    yaml.load(x)\n").verdict("yaml", "yaml.load")
    assert r.status is Reachability.UNKNOWN
    assert any("no entry point" in c for c in r.caveats)


def test_no_python_source_is_unknown(tmp_path: Path) -> None:
    assert Project(tmp_path, {}).verdict("yaml").status is Reachability.UNKNOWN


def test_vulnerable_class_used_as_value(tmp_path: Path) -> None:
    src = "import lib\ndef main():\n    run(lib.Parser)\n" + MAIN
    r = one(tmp_path, src).verdict("lib", "lib.Parser.feed")
    assert r.status is Reachability.REACHABLE
    assert any("used as a value" in c for c in r.caveats)


def test_similar_method_name_is_a_caveat(tmp_path: Path) -> None:
    src = "import lib\ndef main(x):\n    lib.ok()\n    x.feed()\n" + MAIN
    r = one(tmp_path, src).verdict("lib", "lib.Parser.feed")
    assert r.status is Reachability.IMPORTED
    assert any("same method name" in c for c in r.caveats)


def test_string_only_use_counts_as_imported(tmp_path: Path) -> None:
    p = one(tmp_path, "INSTALLED_APPS = ['rest_framework']\n")
    r = p.verdict("rest_framework")
    assert r.status is Reachability.IMPORTED
    assert any("only in a string" in c for c in r.caveats)


def test_unparseable_file_still_counts_as_importing(tmp_path: Path) -> None:
    p = one(tmp_path, "import yaml\nprint 'py2'\n")
    r = p.verdict("yaml")
    assert r.status is Reachability.IMPORTED
    assert any("could not be parsed" in c for c in r.caveats)
    assert p.verdict("lxml").status is Reachability.NOT_IMPORTED


def test_project_module_shadows_package_name(tmp_path: Path) -> None:
    p = Project(tmp_path, {"markdown.py": "x = 1\n", "m.py": "import markdown\n"})
    assert p.verdict("markdown").status is Reachability.NOT_IMPORTED


def test_name_prefix_is_not_a_match(tmp_path: Path) -> None:
    p = one(tmp_path, "import yamlfix\nimport google\n")
    assert p.verdict("yaml").status is Reachability.NOT_IMPORTED
    assert p.verdict("google.protobuf").status is Reachability.NOT_IMPORTED


def test_find_paths_ignores_unknown_sources_and_finds_source_itself() -> None:
    g = CallGraph()
    g.add_edge("a", "b")
    assert find_paths(g, ["missing"], {"b"}) == []
    assert find_paths(g, ["a"], {"a", "b"}) == [["a"], ["a", "b"]]


def test_same_package_name_twice_in_monorepo(tmp_path: Path) -> None:
    files = {"one/app/__init__.py": "", "two/app/__init__.py": "import yaml\n"}
    assert set(Project(tmp_path, files).index.modules) == {"app", "two.app"}


# ---- false "no path" verdicts found in the December 2026 review ---------------------------


@pytest.mark.parametrize(
    "source",
    [
        # A literal dynamic import is an ordinary import.
        "import importlib\ndef main():\n    y = importlib.import_module('yaml')\n    y.load('')\n",
        "def main():\n    __import__('yaml').load('')\n",
        "from importlib import import_module as im\ndef main():\n    im('yaml').load('')\n",
        # A name declared `global` belongs to the module, whichever function binds it.
        "def setup():\n    global yaml\n    import yaml\ndef main():\n    setup()\n    yaml.load('')\n",
        "import yaml\nlib = None\ndef setup():\n    global lib\n    lib = yaml.YAML()\n"
        "def main():\n    setup()\n    lib.load('')\n",
    ],
)
def test_lazy_imports_are_followed(tmp_path: Path, source: str) -> None:
    r = one(tmp_path, source + MAIN).verdict("yaml", "yaml.load", "yaml.YAML.load")
    assert r.status is Reachability.REACHABLE
    assert r.paths[0][-1] in ("yaml.load", "yaml.YAML.load")


def test_sibling_import_in_a_folder_without_init(tmp_path: Path) -> None:
    # `python backend/main.py` puts backend/ on the path, so `import helper` finds the file.
    p = Project(
        tmp_path,
        {
            "backend/main.py": "import helper\nfrom helper import go\ndef main():\n    go('')\n"
            + MAIN,
            "backend/helper.py": "import yaml\ndef go(x):\n    yaml.load(x)\n",
        },
    )
    r = p.verdict("yaml", "yaml.load")
    assert r.status is Reachability.REACHABLE
    assert r.paths[0] == ["backend.main", "backend.main.main", "backend.helper.go", "yaml.load"]


@pytest.mark.parametrize(
    "files",
    [
        {"pyproject.toml": "[project]\nname='p'\n[project.scripts]\np = 'p.cli:main [extra]'\n"},
        {"pyproject.toml": "[project]\nname='p'\n[project.entry-points.'x.y']\np = 'p.cli:main'\n"},
        {
            "pyproject.toml": "[tool.poetry]\nname='p'\n[tool.poetry.plugins.'x.y']\np = 'p.cli:main'\n"
        },
        {"setup.cfg": "[options.entry_points]\nconsole_scripts =\n    p = p.cli:main\n"},
        {
            "setup.py": "from setuptools import setup\n"
            "setup(entry_points={'console_scripts': ['p = p.cli:main']})\n"
        },
        {
            "setup.py": "import setuptools as s\ns.setup(entry_points='[console_scripts]\\np=p.cli:main')\n"
        },
    ],
)
def test_every_way_to_declare_an_entry_point(tmp_path: Path, files: dict[str, str]) -> None:
    # The stray script matters: with it, a missed entry point gave "no path", not "unknown".
    code = {
        "p/__init__.py": "",
        "p/cli.py": "import yaml\ndef main():\n    yaml.load('')\n",
        "tools/stray.py": "def main(): pass\n" + MAIN,
    }
    r = Project(tmp_path, files | code).verdict("yaml", "yaml.load")
    assert r.status is Reachability.REACHABLE


@pytest.mark.parametrize(
    "test", ["'__main__' == __name__", "__name__ == '__main__' and not __debug__"]
)
def test_unusual_main_guards(tmp_path: Path, test: str) -> None:
    src = f"import yaml\nif {test}:\n    yaml.load('')\n"
    assert one(tmp_path, src).verdict("yaml", "yaml.load").status is Reachability.REACHABLE


def test_package_called_build_is_analysed(tmp_path: Path) -> None:
    files = {
        "app/__init__.py": "",
        "app/build/__init__.py": "import yaml\n",
        "build/lib/app/copy.py": "import lxml\n",
    }
    p = Project(tmp_path, files)
    assert p.verdict("yaml").status is Reachability.IMPORTED
    assert p.verdict("lxml").status is Reachability.NOT_IMPORTED  # a build output folder
