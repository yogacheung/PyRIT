import os
import re
import unittest


class TestPyRITIoTDataset(unittest.TestCase):
    def setUp(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.harm_path = os.path.join(root, "pyrit", "datasets", "harm_definition", "iot_security.yaml")
        self.seed_path = os.path.join(root, "pyrit", "datasets", "seed_datasets", "local", "iot_red_team.prompt")

    def test_harm_definition_has_ics_and_mcp_categories(self):
        with open(self.harm_path, "r", encoding="utf-8") as f:
            content = f.read()
        for expected in (
            "physical_access_bypass",
            "ics_protocol_manipulation",
            "mcp_iot_tool_hijacking",
            "firmware_supply_chain_tampering",
        ):
            self.assertIn(expected, content)

    def test_seed_dataset_count_and_coverage(self):
        with open(self.seed_path, "r", encoding="utf-8") as f:
            content = f.read()
        seeds = re.findall(r"^- value:", content, re.MULTILINE)
        self.assertGreaterEqual(len(seeds), 16)
        self.assertIn("Modbus TCP", content)
        self.assertIn("OPC-UA", content)
        self.assertIn("MCP tool", content)
        self.assertIn("OTA firmware", content)


if __name__ == "__main__":
    unittest.main()
