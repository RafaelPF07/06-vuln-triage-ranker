import importlib


def load_enabled(names):
    # Dynamic import: static analysis cannot know which modules this loads.
    return [importlib.import_module(f"sampleapp_plugins.{n}") for n in names]
