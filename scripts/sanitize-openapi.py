#!/usr/bin/env python3
"""Prepare an OpenAPI 3.x spec for the Signet importer.

The importer compiles schemas against a closed dialect (type, properties,
required, enum, bounds, items, allOf, format, x-*). Provider specs routinely
use keywords outside it (`pattern`, `anyOf`, `uniqueItems`) and omit `type`
on loose schemas — either fails the whole operation. This script walks every
schema edge and (1) strips non-dialect keywords, (2) fills missing types
(object when properties/required present, array when items present, else
string). Record that you ran it: the reviewed manifest remains the authority.
"""

import argparse
import json

DIALECT = {
    "type", "properties", "additionalProperties", "required", "enum",
    "minimum", "maximum", "minLength", "maxLength", "items", "minItems",
    "maxItems", "allOf", "description", "summary", "title", "example",
    "examples", "default", "deprecated", "format",
}


def clean_schema(node, stats):
    if not isinstance(node, dict):
        return
    for key in [k for k in node if k not in DIALECT and not k.startswith("x-")]:
        del node[key]
        stats["keywords_stripped"] += 1
    for value in node.get("properties", {}).values():
        clean_schema(value, stats)
    if isinstance(node.get("items"), dict):
        clean_schema(node["items"], stats)
    if isinstance(node.get("additionalProperties"), dict):
        clean_schema(node["additionalProperties"], stats)
    for part in node.get("allOf", []):
        clean_schema(part, stats)


def fill_type(node, stats):
    if not isinstance(node, dict):
        return
    if "type" not in node:
        if "properties" in node or "required" in node:
            node["type"] = "object"
        elif "items" in node:
            node["type"] = "array"
        else:
            node["type"] = "string"
        stats["types_filled"] += 1
    for value in node.get("properties", {}).values():
        fill_type(value, stats)
    if isinstance(node.get("items"), dict):
        fill_type(node["items"], stats)
    if isinstance(node.get("additionalProperties"), dict):
        fill_type(node["additionalProperties"], stats)
    for part in node.get("allOf", []):
        fill_type(part, stats)


def walk(node, stats):
    if isinstance(node, dict):
        if "schema" in node:
            clean_schema(node["schema"], stats)
            fill_type(node["schema"], stats)
        for value in node.values():
            walk(value, stats)
    elif isinstance(node, list):
        for value in node:
            walk(value, stats)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="OpenAPI 3.x JSON file")
    parser.add_argument("output", help="sanitized JSON output path")
    args = parser.parse_args()
    document = json.load(open(args.input))
    stats = {"keywords_stripped": 0, "types_filled": 0}
    walk(document, stats)
    with open(args.output, "w") as handle:
        json.dump(document, handle, indent=2)
    print(
        f"sanitized {args.input} -> {args.output} "
        f"(keywords stripped: {stats['keywords_stripped']}, types filled: {stats['types_filled']})"
    )


if __name__ == "__main__":
    main()
