"""kiz's own containers: a root file system they cannot write, no capabilities, no privilege gain.

If one is taken over, it cannot change its own code or leave files behind outside its volumes.
"""
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def block(text, service):
    start = text.index(f"\n  {service}:\n")
    end = text.find("\n\n", start + 1)
    return text[start:end if end > 0 else None]


class HardeningTest(unittest.TestCase):
    compose = (REPO / "compose.yaml").read_text()

    def test_kiz_containers_are_read_only_with_no_capabilities(self):
        for service in ("kiz-core", "kiz-dashboard", "kiz-bootstrap", "wazuh-forward", "wazuh-retention", "wazuh-web-guard"):  # not share-tunnel: see test_share.py
            b = block(self.compose, service)
            self.assertIn("read_only: true", b, service)
            self.assertIn("cap_drop: [ALL]", b, service)
            self.assertIn('security_opt: ["no-new-privileges:true"]', b, service)

    def test_the_python_containers_get_a_small_tmp_in_memory(self):
        for service in ("kiz-core", "kiz-dashboard", "kiz-bootstrap"):
            self.assertIn("tmpfs: [/tmp]", block(self.compose, service), service)


    def test_only_wazuh_forward_writes_the_kiz_agents_spool_and_kiz_core_reads_it(self):
        # what the targets send has a volume of its own (it still shares the disk: wazuh.Spool caps it)
        self.assertIn("- kiz-agent-spool:/var/lib/kiz-agent-spool\n", block(self.compose, "wazuh-forward"))
        self.assertIn("- kiz-agent-spool:/var/lib/kiz-agent-spool:ro ", block(self.compose, "kiz-core"))
        services = self.compose[self.compose.index("\nservices:\n"):self.compose.index("\nvolumes:\n")]
        users = re.findall(r"\n  ([a-z0-9-]+):\n(?:(?!\n  [a-z0-9-]+:\n).)*kiz-agent-spool", services, re.S)
        self.assertEqual(sorted(users), ["kiz-core", "wazuh-forward"])
        self.assertIn("\n  kiz-agent-spool:\n", self.compose[self.compose.index("\nvolumes:\n"):])

    def test_a_new_spool_volume_belongs_to_kiz_core_s_user(self):
        # Docker copies the image's folder (owner too) into a new volume: else it is root's and the first write fails
        docker = (REPO / "kiz-core" / "Dockerfile").read_text()
        self.assertIn("mkdir -p /out/var/lib/kiz /out/var/lib/kiz-agent-spool", docker)
        self.assertIn("chown 10001:10001 /out/var/lib/kiz /out/var/lib/kiz-agent-spool", docker)


if __name__ == "__main__":
    unittest.main()
