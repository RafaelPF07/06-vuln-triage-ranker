import yaml as y  # alias: reachability must resolve y.load -> yaml.load


def load_config(path):
    with open(path, encoding="utf-8") as fh:
        return _parse(fh)


def _parse(fh):
    # FullLoader on PyYAML < 5.4 is affected by CVE-2020-14343 (GHSA-8q59-q68h-6hv4).
    return y.load(fh, Loader=y.FullLoader)
