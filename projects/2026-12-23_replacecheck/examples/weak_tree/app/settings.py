import json
from types import SimpleNamespace


def load(path="config.json"):
    with open(path, encoding="utf-8") as handle:
        return SimpleNamespace(**json.load(handle))
