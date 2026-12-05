#!/usr/bin/env python3
"""Compile one JSON OpenAPI path-only GET plus a reviewed Signet policy overlay."""
import argparse
import json
import re
import sys
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def resolve(spec, obj):
    """Only local component references; never access the network."""
    seen = set()
    while "$ref" in obj:
        ref = obj["$ref"]
        require(len(obj) == 1 and re.fullmatch(r"#/components/(parameters|schemas)/[\w.-]+", ref)
                and ref not in seen, "unsupported or circular reference")
        seen.add(ref)
        _, _, group, name = ref.split("/")
        obj = spec["components"][group][name]
    return obj


def compile_manifest(spec, op_id, policy):
    require(spec["openapi"].startswith("3.0."), "this importer supports OpenAPI 3.0 JSON")
    matches = [(path, item, item["get"]) for path, item in spec["paths"].items()
               if item.get("get", {}).get("operationId") == op_id]
    require(len(matches) == 1, "expected exactly one GET operation")
    path, item, op = matches[0]
    require("$ref" not in item and "requestBody" not in op, "unsupported path or GET body")
    servers = op.get("servers", item.get("servers", spec.get("servers", [])))
    require(len(servers) == 1 and "variables" not in servers[0], "one fixed origin required")
    origin = servers[0]["url"]
    require(re.fullmatch(r"https://[a-z0-9.-]+(:[0-9]+)?", origin), "canonical HTTPS origin required")
    params = {}
    for raw in item.get("parameters", []) + op.get("parameters", []):
        p = resolve(spec, raw)
        require(p["in"] == "path" and p.get("required") is True and
                p.get("style", "simple") == "simple" and not p.get("allowReserved"),
                "only required simple path parameters supported")
        schema = resolve(spec, p["schema"])
        require(set(schema) <= {"type", "description", "example"} and
                schema["type"] in {"integer", "string"}, "unsupported path schema")
        require(p["name"] not in params, "duplicate path parameter")
        params[p["name"]] = schema["type"]
    require(set(policy) == {"operation", "description", "exact_target", "output"}, "invalid overlay")
    targets = policy["exact_target"]
    require(isinstance(targets, list) and len(targets) == len(params), "expected one binding per parameter")
    require(set(params) == set(targets) == set(re.findall(r"{(\w+)}", path)),
            "every path parameter must be bound by the grant")
    output = policy["output"]
    require(set(output) == {"field", "allowed"} and isinstance(output["allowed"], list)
            and output["allowed"] and all(isinstance(v, str) for v in output["allowed"]),
            "output must have an explicit string allowlist")
    response = op["responses"]["200"]["content"]["application/json"]["schema"]
    field = resolve(spec, resolve(spec, response)["properties"][output["field"]])
    require(field.get("type") == "string" and
            ("enum" not in field or set(output["allowed"]) <= set(field["enum"])),
            "output must narrow an upstream string field")
    return {"version": 1, "operation": policy["operation"], "description": policy["description"],
            "method": "GET", "origin": origin, "path": path, "parameters": params, "output": output}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("spec", type=Path)
    parser.add_argument("--op-id", required=True)
    parser.add_argument("--overlay", type=Path, required=True)
    args = parser.parse_args()
    try:
        manifest = compile_manifest(json.loads(args.spec.read_bytes()), args.op_id,
                                    json.loads(args.overlay.read_bytes()))
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        sys.exit(f"Unsupported operation or policy: {exc}")
    print(json.dumps(manifest, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
