# Study notes

Claude wrote the core of this project (ADR-007). These notes are here so that you can explain it, change it and rebuild parts of it yourself. In an interview, say who wrote what if asked. "I directed it, checked it, and here is what I would change" is a good answer only when you can do the exercises at the end.

Suggested order: sections 1 and 2, exercises 1-3, section 3, exercises 4-6, then 4 to 6.

## 1. The whole tool in one minute

1. Read exact versions from a lockfile.
2. Ask OSV which advisories affect those versions, and merge aliases (GHSA, PYSEC, CVE) into one finding.
3. Add EPSS (probability of exploitation), KEV (already exploited) and CVSS (severity).
4. Parse the project's own source, build a call graph, and look for a path to the vulnerable function.
5. Multiply the signals into a score, sort, and explain every factor.

One real finding, from `uv run vulnrank scan tests\fixtures\sample_project -f markdown --top 2` on 2026-12-22:

| Factor | PyYAML GHSA-8q59-q68h-6hv4 | libwebp in Pillow GHSA-j7hp-h8jx-5ppr |
|---|---|---|
| p_exploit | EPSS 0.0624 | 1.0 (in KEV) |
| impact | CVSS 9.3 / 10 = 0.93 | 8.8 / 10 = 0.88 |
| reach_factor | reachable: 1.0 | imported, functions unknown: 0.7 |
| depth_factor | direct: 1.0 | direct: 1.0 |
| score | 0.0624 x 0.93 = **0.058** | 0.88 x 0.7 = **0.616** |

## 2. CVSS by hand

Vector `AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` (network, easy, no login, a user must open something, everything lost).

1. ISS = 1 - (1 - 0.56)^3 = 1 - 0.0852 = 0.9148
2. Impact = 6.42 x 0.9148 = 5.873
3. Exploitability = 8.22 x 0.85 (AV:N) x 0.77 (AC:L) x 0.85 (PR:N) x 0.62 (UI:R) = 2.835
4. Sum = 8.708. CVSS rounds **up** to one decimal: **8.8**

Now without looking: `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` (a remote crash). Solution: ISS = 0.56, Impact = 3.595, Exploitability = 3.887, sum 7.482, score **7.5**. So every easy remote crash is "high". 336 of our 654 findings score 7.0 or more, which is why CVSS alone does not sort much.

## 3. Reachability

### `resolve_relative(module, is_package, level, target)` in imports.py
**What.** Turns `from ..models import X` into an absolute name.
**Why this way.** Level 1 means "the package I am in". A package's `__init__.py` *is* that package, so it drops `level - 1` name parts; an ordinary module drops `level`.
**Example.**

| Call | Drops | Result |
|---|---|---|
| `("shop.api.views", False, 2, "models")` | 2 | `shop.models` |
| `("shop.api", True, 1, "views")` | 0 | `shop.api.views` |
| `("shop.api.views", False, 1, None)` | 1 | `shop.api` |

**Follow-up: what if the level is too high?** It raises `ValueError`; the caller records it as an unresolved import instead of guessing.

### `collect_imports(source, module, is_package)` in imports.py
**What.** Walks the syntax tree and returns one `ImportBinding(local_name, target, module, scope, lineno)` per bound name.
**Why this way.** Parsing with `ast` never runs the code. Scope is stored because an import inside a function is only visible there. Both branches of `try/except ImportError` are kept, since we cannot know which one runs.
**Example.** In module `app.cli`:

```python
import os.path  # os     -> os            (only the first part is bound)
import yaml as y  # y      -> yaml
from . import config  # config -> app.config


def f():
    from json import loads as l  # l      -> json.loads, scope app.cli.f
```

`imported_modules()` also contains `os.path`, because the package check needs the full name although Python binds only `os`.
**Follow-up: what about `importlib.import_module(name)`?** With a literal string it becomes a binding. With a variable it is recorded as dynamic, and the report carries a caveat.
**Follow-up: what does `global yaml` before `import yaml` change?** The name then belongs to the module, so another function can use it. The first version gave it to the importing function, and `yaml.load` elsewhere looked unused.

### `project_imports(index)` in imports.py
**What.** Runs `collect_imports` on every module and adds sibling imports: `python backend/main.py` puts `backend/` on the path, so `import helper` there means `backend/helper.py`.
**Why both readings are kept.** We do not know how the file is started, so `import redis` next to a file `redis.py` may be either. Keeping both can only add paths, and an extra path is the cheaper mistake.

### `collect_imports_text` in imports.py
**What.** A regex fallback for files `ast` cannot parse, such as Python 2 code.
**Why.** Otherwise one broken file could turn a used package into "not imported", which is the dangerous direction.

### Entry points: `index_project` in project.py
**What.** Where execution can start: scripts and plugins declared in `pyproject.toml`, `setup.cfg` or `setup.py`, `__main__.py`, main guards, and every module if a web framework is used.
**Why it matters more than it looks.** A missed entry point alone gives "unknown". A missed one next to one that was found gives "no path", which looks like evidence. That was a real bug: `setup.py` scripts were not read, so one stray script with a main guard made the whole application look dead.

### `build_call_graph(index, imports)` in callgraph.py
**What.** Nodes are functions, classes, module bodies and external names like `yaml.load`. An edge A -> B means "running A may run B".
**How.** Two passes. Pass 1 (`_Collector`) notes what each scope binds: definitions, parameters, `x = Something()`. Pass 2 (`_EdgeVisitor`) walks the code again and resolves each name through those bindings. Two passes are needed because Python functions can use names defined further down.
**Choices to defend (ADR-005).**
- Reading a function counts as calling it. That covers `map(yaml.load, xs)`, URL tables and callbacks with one rule.
- Touching a class reaches all its methods, because we rarely know which object `obj.save()` is called on.
- `x.load()` on an unknown parameter gives no edge, only a caveat. An edge to every `*.load` would make everything reachable.

**Example.** `sampleapp/config.py` has `import yaml as y` and `y.load(fh)` inside `_parse`. `y` resolves to `yaml`, so the edge is `sampleapp.config._parse -> yaml.load`.
**Follow-up: is it sound?** No. It over-approximates where it can (classes, references) but misses computed names, templates and calls on unknown objects. That is why the score never drops to zero.

### `_Resolver.canon` and `_in_scope` in callgraph.py
**What.** `canon` follows re-exports: if `app/compat.py` says `from yaml import load`, then `app.compat.load` becomes `yaml.load`. `_in_scope` looks up one name and caches the answer.
**Why the cache and the cycle guard.** `self.x = self.x.y` and modules importing each other sent the first version around in circles, and one evaluation repo ran for minutes. A name already being resolved now returns nothing new.
**Follow-up: what does the guard cost?** An answer cut by a cycle may be incomplete, so it is kept only until the outermost lookup ends.

### `find_paths(graph, sources, targets, max_paths)` in analyze.py
**What.** Breadth-first search from all entry points at once. Each node remembers the parent that found it first; walking back gives the path.
**Why BFS.** It visits nodes in order of distance, so the first path found is a shortest one. Depth-first search finds *a* path, often a long one. Cost: O(nodes + edges).
**Example.** Edges `main -> a, b`, `a -> c`, `b -> yaml.load`, `c -> yaml.load`. The queue is `main, a, b, c, yaml.load`; `yaml.load` was first found from `b`, so the path is `main -> b -> yaml.load`.
**Follow-up: what about recursion?** A node with a parent is never queued again, so cycles end.

### `analyze_advisory(...)` in analyze.py
**What.** The verdict, in this order: no source -> UNKNOWN; no import and no string naming the package -> NOT_IMPORTED; no symbol data -> IMPORTED; a path -> REACHABLE; no entry point -> UNKNOWN; otherwise IMPORTED.
**Example.** With symbol `PIL.ImageFont.truetype` in a project that only uses `PIL.Image.open`: imported, no path, factor 0.3.
**Follow-up: why does the match also work upwards?** If code passes the class `Foo` around, `Foo.bar` may be called through a name we cannot see, so using `Foo` counts, with a caveat.

## 4. Scoring

### `score_finding(finding, weights)` in scoring.py
**What.** `p_exploit x impact x reach_factor x depth_factor`, plus one explanation line per factor.
**Why multiply.** Expected loss is probability times damage. With addition, a bug nobody exploits would still collect points for severity.
**Why the probability and not the percentile.** EPSS 0.06 is about the 94th percentile and 1.0 is the 100th. The percentile hides a factor of 16.
**Why "not imported" is 0.2 for a direct and 0.5 for a transitive package.** You never import a transitive package yourself, so "not imported" is expected there and says almost nothing. For a direct dependency it is some evidence.
**Missing data.** EPSS 0.01, CVSS 7.0, both printed. Zero would send unscored findings to the bottom.
**Follow-up: what is wrong with the 0.01?** It is higher than many real scores. With advisories from after the ranking date included, one relevant finding with a real score of 0.002 sank below dozens of unscored ones. The weight was kept, because changing it after seeing that would be tuning on the test set.

### `rank(findings, weights)` in scoring.py
**What.** Sorts by (KEV first, score descending, advisory ID, package, version).
**Why a KEV tier.** KEV is an observation, EPSS is a forecast. A KEV entry should not sink because a static analysis found no import.
**Why the ID at the end.** Equal scores must give the same order on every run.
**Follow-up: can the first item have a lower score than the second?** Yes, a KEV finding can. The explanation says why.

### `add_context(ranked)` in explain.py
**What.** Three sentences per finding: its place by CVSS and EPSS alone, why it is above the next one, and where it would be if the reachability verdict were wrong.
**Why it works.** The score is a product, so the ratio of two scores is the product of the ratios of their factors. In the sample project, PyYAML's 0.058 is 1.9 times the 0.031 below it: exploit probability x1.3 and reachability x1.4.
**The third sentence** divides the score by its reachability factor and looks up the new place by binary search. A test compares it with a real re-ranking.

## 5. Metrics and evaluation

Example for all of these: order `a b c d e`, relevant `{b, e}`.

| Function in metrics.py | Answers | Example |
|---|---|---|
| `precision_at_k` | How much of the top k was worth it? | k=2: 1/2 = 0.5 |
| `recall_at_k` | How much did the top k catch? | k=2: 1/2 = 0.5 |
| `effort_to_cover` | How far must I read? | all: 5; half: 2 |
| `ndcg_at_k` | Are the hits near the top? | (0.631 + 0.387) / (1 + 0.631) = 0.624 |
| `kendall_tau` | How similar are two orders? | `abc` vs `bac`: (2 - 1) / 3 = 0.33 |
| `expected_effort_random` | What does chance give? | 2 x (5 + 1) / (2 + 1) = 4 |

**Follow-up: why (n + 1) / (r + 1)?** The r relevant items cut the others into r + 1 gaps that are equally long on average.
**Follow-up: why NaN for recall without relevant items?** 0 or 1 would silently distort an average.

**Bootstrap** (`scripts/compute_metrics.py`). Draw repos with replacement, recompute the mean, repeat 10,000 times, take the 2.5% and 97.5% points. Repos are drawn, not findings, because findings of one repo are not independent. The remaining problem: the same CVE appears in several repos, so the intervals are still too narrow.

**Look-ahead.** EPSS and KEV are dated on or before the ranking date; labels come from after it; weights were committed before scanning. What remains: OSV records are today's, so a CVSS vector may have been corrected later.

## 6. Interview questions, with our numbers

1. **Why not sort by CVSS?** It measures damage, not likelihood. In the sample project the exploited libwebp bug is 9th of 63 by CVSS and 1st with vulnrank. In the evaluation CVSS needed 8.0 findings per repo, vulnrank 2.8. Add at once: 5 repos, 2 CVEs, and a label made from EPSS.
2. **What does EPSS predict?** The probability of observed exploitation activity in the next 30 days, per CVE. It knows nothing about your code and has no score for advisories without a CVE.
3. **The formula?** Section 4. Changing any weight by 50% keeps a mean Kendall tau of at least 0.84.
4. **How does reachability work?** Imports per scope, function-level graph, BFS from entry points, path and caveats.
5. **What can it not see?** Computed imports and `getattr`, plugins, templates, framework calls, native code, unknown objects.
6. **Where do the vulnerable functions come from?** A list of 19 curated entries, because OSV rarely has them (0 of 221 sampled). It covered 308 of 654 findings. Claude drafted most entries; say whether you have checked them.
7. **How did you evaluate, and does it work?** 29 repos at early-2023 commits, ranked as of 2024-02-29. Better than CVSS, **not better than EPSS alone** (2.8 against 2.6). Say this before they find it.
   **And with a label that does not come from EPSS?** The second study (post-hoc, `scripts/kev_study.py`): the day before CISA listed a flaw as exploited, it was on average at place 2.8 with vulnrank, 24.8 with CVSS and 4.3 with EPSS. Only 3 CVEs, so no interval. The lead over EPSS turns around on the primary measure if one incomplete EPSS file is used as it is.
8. **How wrong is "not reachable"?** In 30 checked cases the statement about the code was always right. But for "not imported", the vulnerable code still ran through another component in 6 of 15 and was unclear in 7. For "no path to the function" it was right in 15 of 15 (interval 80% to 100%). A later review still found 4 wrong ones among 235, all from a wrong import name. A sample of 15 easily misses an error rate of 2%.
9. **Direct or transitive?** Shortest path in the lockfile graph. "Not imported" is expected for transitive packages, hence 0.5.
10. **Why OSV?** Exact-version batch queries, GitHub and PyPA data together, nothing gets installed.
11. **Why merge aliases?** One flaw has up to three IDs and would take several places. Union-find groups them.
12. **What is SARIF?** A JSON format for findings; GitHub shows it in the Security tab. Our output validates against the official schema. The upload itself is untested.
13. **What next?** Labels that can test reachability, a better rule for missing EPSS, and looking inside direct dependencies for transitive reachability.
14. **Is the tool itself a risk?** It parses and never runs the scanned code. `--pip-audit` is optional because it can run build code.

**"So why use it instead of EPSS?"** On the ranking label, no advantage was shown. What it adds is a reason for each position, KEV on top, a rule for unscored findings, and evidence from your own code. That is a design argument, not a measured result.

## 7. Exercises

Work on a branch (`git switch -c practice`). Replace the function body with `raise NotImplementedError`, write it from memory, run the test, then compare with `git diff`.

| # | Re-implement | Test | Time |
|---|---|---|---|
| 1 | `resolve_relative` | `uv run pytest tests\test_imports.py -k resolve_relative` | 20 min |
| 2 | `precision_at_k`, `recall_at_k`, `effort_to_cover` | `uv run pytest tests\test_metrics.py` | 30 min |
| 3 | `find_paths` | `uv run pytest tests -k find_paths` | 40 min |
| 4 | `score_finding` and `rank` | `uv run pytest tests\test_scoring.py` | 60 min |
| 5 | `visit_Import` and `visit_ImportFrom` | `uv run pytest tests\test_imports.py` | 60 min |
| 6 | `ndcg_at_k`, `kendall_tau` | `uv run pytest tests\test_metrics.py` | 40 min |
| 7 | `analyze_advisory` | `uv run pytest tests\test_reachability.py tests\test_callgraph.py` | 90 min |

Without code:

- Pick five rows of `eval/reachability_review.csv`. Run `uv run python scripts\sample_unreachable.py` to see which repo each one is, read the source, and decide whether you agree.
- Open three entries in `symbols.toml` and their fix commits. Is the function right? Is a public wrapper missing?
- Write ADR-010: would you keep 0.01 as the default for a missing EPSS score? What data would you need to decide, given that this evaluation is already used up?
