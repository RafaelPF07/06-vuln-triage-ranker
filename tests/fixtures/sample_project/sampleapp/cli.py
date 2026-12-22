import sys

from .config import load_config
from . import plugins


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "config.yml"
    cfg = load_config(path)
    plugins.load_enabled(cfg.get("plugins", []))
    print(cfg.get("name", "sampleapp"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
