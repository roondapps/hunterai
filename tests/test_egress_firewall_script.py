import subprocess
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "apply-hunterai-egress-firewall.sh"


class EgressFirewallScriptTests(unittest.TestCase):
    def test_dry_run_contains_private_network_denies_and_default_deny(self):
        result = subprocess.run(
            ["bash", str(SCRIPT), "--dry-run"],
            check=True,
            capture_output=True,
            text=True,
        )
        # Dry-run output is shell-escaped; normalize escaped commas before
        # checking the iptables argument lists.
        output = result.stdout.replace("\\,", ",")
        self.assertIn("-A HUNTERAI_EGRESS -d 172.30.0.0/24 -j ACCEPT", output)
        self.assertIn("-A HUNTERAI_EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", output)
        self.assertIn("-A HUNTERAI_EGRESS -d 169.254.0.0/16 -j DROP", output)
        self.assertIn("-A HUNTERAI_EGRESS -d 10.0.0.0/8 -j DROP", output)
        self.assertIn("-A HUNTERAI_EGRESS -p tcp -m multiport --dports 80,443 -j ACCEPT", output)
        self.assertIn("-A HUNTERAI_EGRESS -j DROP", output)
        self.assertIn("-I DOCKER-USER 1 -s 172.30.0.3/32 -j HUNTERAI_EGRESS", output)
        self.assertIn("Dry run complete; no firewall changes were made.", output)

    def test_dry_run_does_not_require_host_firewall_privileges(self):
        result = subprocess.run(
            ["bash", str(SCRIPT), "--dry-run"],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("iptables", result.stdout)
        self.assertNotIn("DOCKER-USER chain is unavailable", result.stderr)

    def test_unknown_argument_fails(self):
        result = subprocess.run(
            ["bash", str(SCRIPT), "--apply-now"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Usage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
