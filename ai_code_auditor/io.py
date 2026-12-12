"""Strict bounded JSON for local policy and reviewer input."""
import json
from .scan import read_regular


def read_json(path, limit=2 * 1024 * 1024):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def invalid(_):
        raise ValueError("invalid JSON numeric constant")

    return json.loads(read_regular(path, limit).decode("utf-8-sig"),
                      object_pairs_hook=pairs, parse_constant=invalid)
