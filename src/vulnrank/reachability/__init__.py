"""Static reachability analysis of the scanned project's own source code.

project.py    PLUMBING  find .py files, map paths to module names, find entry points
imports.py    CORE      resolve import statements (aliases, from-imports, relative imports)
callgraph.py  CORE      build a call graph of project functions plus calls into dependencies
analyze.py    CORE      decide REACHABLE / IMPORTED / NOT_IMPORTED / UNKNOWN per advisory
"""
