"""Contract checks for the published JSON schemas and examples."""

import json
import unittest
from pathlib import Path

from rpo.policy import manifest_template


ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


def load_json(path):
    return json.loads((DOCS / path).read_text(encoding="utf-8"))


class SchemaContractTests(unittest.TestCase):
    def test_manifest_schema_id_matches_example_reference(self):
        schema = load_json("manifest.schema.json")
        example = load_json("manifest.example.json")
        self.assertEqual(schema["$id"], example["$schema"])
        self.assertEqual(schema["properties"]["version"]["const"], 1)

    def test_manifest_schema_declares_all_permission_categories(self):
        schema = load_json("manifest.schema.json")
        permissions = schema["properties"]["declared_permissions"]["properties"]
        self.assertEqual(set(permissions), {"files", "network", "mounts", "capabilities", "syscalls"})
        self.assertEqual(set(permissions["files"]["properties"]), {"read", "write", "metadata"})

    def test_manifest_example_is_compatible_with_schema_shape(self):
        schema = load_json("manifest.schema.json")
        example = load_json("manifest.example.json")
        self.assertTrue(set(schema["required"]).issubset(example))
        app_properties = schema["properties"]["application"]["properties"]
        self.assertTrue(set(app_properties).issubset(example["application"]))
        declared = example["declared_permissions"]
        declared_schema = schema["properties"]["declared_permissions"]["properties"]
        self.assertTrue(set(declared).issubset(declared_schema))
        for category, definition in declared_schema.items():
            if category not in declared:
                continue
            if definition["type"] == "array":
                self.assertIsInstance(declared[category], list)
            elif definition["type"] == "object":
                self.assertIsInstance(declared[category], dict)

    def test_policy_manifest_template_contains_mounts_and_all_file_modes(self):
        value = manifest_template("/usr/bin/demo", "a" * 64)
        declared = value["declared_permissions"]
        self.assertEqual(set(declared), {"files", "network", "capabilities", "mounts", "syscalls"})
        self.assertEqual(set(declared["files"]), {"read", "write", "metadata"})

    def test_backup_schema_requires_hashes_and_per_snapshot_counts(self):
        schema = load_json("backup.schema.json")
        item = schema["properties"]["files"]["items"]
        self.assertEqual(set(item["required"]), {"path", "size", "event_count", "sha256"})
        self.assertEqual(schema["properties"]["format"]["const"], "rpo-sqlite-backup")

    def test_event_schema_caps_match_runtime_limits(self):
        schema = load_json("event.schema.json")
        properties = schema["properties"]
        self.assertEqual(properties["executable"]["maxLength"], 4096)
        self.assertEqual(properties["resource"]["maxLength"], 4096)
        self.assertEqual(properties["executable_sha256"]["maxLength"], 128)
        self.assertEqual(properties["pid_namespace"]["maxLength"], 128)
        self.assertEqual(properties["result"]["maxLength"], 128)

    def test_schema_files_are_valid_json_documents(self):
        for name in ("event.schema.json", "backup.schema.json", "manifest.schema.json"):
            with self.subTest(name=name):
                value = load_json(name)
                self.assertIsInstance(value, dict)
                self.assertEqual(value.get("$schema"), "https://json-schema.org/draft/2020-12/schema")
        example = load_json("manifest.example.json")
        self.assertEqual(example["$schema"], load_json("manifest.schema.json")["$id"])


if __name__ == "__main__":
    unittest.main()
