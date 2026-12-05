"""Offline tests for the supported read-only OpenAPI profile."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
module = importlib.util.spec_from_file_location("import_openapi", ROOT / "scripts/import-openapi.py")
importer = importlib.util.module_from_spec(module)
module.loader.exec_module(importer)
EXAMPLE = ROOT / "examples/github-issue-state"


class ImportRead(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads((EXAMPLE / "overlay.json").read_text())
        params = {}
        for name, ty in [("owner", "string"), ("repo", "string"), ("issue_number", "integer")]:
            params[name] = {"in": "path", "name": name, "required": True, "schema": {"type": ty}}
        self.op = {"operationId": "issues/get", "description": "untrusted prose",
                   "parameters": [{"$ref": f"#/components/parameters/{n}"} for n in params],
                   "responses": {"200": {"content": {"application/json": {
                       "schema": {"$ref": "#/components/schemas/issue"}}}}}}
        self.spec = {"openapi": "3.0.3", "servers": [{"url": "https://api.github.com"}],
                     "paths": {"/repos/{owner}/{repo}/issues/{issue_number}": {"get": self.op}},
                     "components": {"parameters": params, "schemas": {"issue": {"properties": {
                         "state": {"type": "string"}, "body": {"type": "string"}}}}}}

    def compile(self):
        return importer.compile_manifest(self.spec, "issues/get", self.policy)

    def test_reproduces_published_example(self):
        self.assertEqual(self.compile(), json.loads((EXAMPLE / "manifest.json").read_text()))

    def test_omitted_target(self):
        self.policy["exact_target"].remove("issue_number")
        with self.assertRaises(ValueError):
            self.compile()

    def test_remote_ref(self):
        self.op["parameters"][0] = {"$ref": "https://example.invalid/parameter.json"}
        with self.assertRaises(ValueError):
            self.compile()

    def test_unsupported_query(self):
        self.op["parameters"].append({"in": "query", "name": "fields"})
        with self.assertRaises(ValueError):
            self.compile()
