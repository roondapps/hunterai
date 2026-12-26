import subprocess
import unittest
from pathlib import Path


SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "scripts"
    / "apply-hunterai-egress-firewall.sh"
)


class EgressFirewallScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = subprocess.run(
            ["bash", str(SCRIPT), "--dry-run"],
            check=True,
            capture_output=True,
            text=True,
        )
        cls.lines = cls.result.stdout.splitlines()

    def test_denies_private_and_reserved_destinations(self):
        output = "\n".join(self.lines)
        for cidr in (
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
        ):
            self.assertIn(
                f"-A HUNTERAI_EGRESS -d {cidr} -j DROP",
                output,
            )

    def test_does_not_allow_compose_subnet_as_an_egress_exception(self):
        output = "\n".join(self.lines)
        self.assertNotIn(
            "-A HUNTERAI_EGRESS -d 172.30.0.0/24 -j ACCEPT",
            output,
        )
        self.assertIn(
            "-A HUNTERAI_EGRESS -d 172.16.0.0/12 -j DROP",
            output,
        )

    def test_allows_established_and_public_web_only_then_default_denies(self):
        output = "\n".join(self.lines)
        self.assertIn(
            "-A HUNTERAI_EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            output,
        )
        self.assertIn(
            "-A HUNTERAI_EGRESS -p tcp -m multiport --dports 80,443 -j ACCEPT",
            output,
        )
        self.assertIn("-A HUNTERAI_EGRESS -j DROP", output)
        self.assertIn(
            "-I DOCKER-USER 1 -s 172.30.0.3/32 -j HUNTERAI_EGRESS",
            output,
        )
        self.assertIn("Dry run complete; no firewall changes were made.", output)

    def test_private_destination_denies_precede_established_accept(self):
        private_deny = next(
            index for index, line in enumerate(self.lines)
            if "-d 10.0.0.0/8 -j DROP" in line
        )
        established_accept = next(
            index for index, line in enumerate(self.lines)
            if "--ctstate ESTABLISHED,RELATED -j ACCEPT" in line
        )
        self.assertLess(
            private_deny,
            established_accept,
            "private destination denies must not be bypassed by conntrack state",
        )

    def test_rebuild_guard_is_installed_before_flush_and_removed_after_policy_jump(self):
        guard = "-I DOCKER-USER 1 -s 172.30.0.3/32 -m comment --comment HUNTERAI_EGRESS_REBUILD_GUARD -j DROP"
        flush = "iptables -F HUNTERAI_EGRESS"
        jump = "-I DOCKER-USER 1 -s 172.30.0.3/32 -j HUNTERAI_EGRESS"
        remove_guard = "-D DOCKER-USER -s 172.30.0.3/32 -m comment --comment HUNTERAI_EGRESS_REBUILD_GUARD -j DROP"
        guard_index = next(i for i, line in enumerate(self.lines) if guard in line)
        flush_index = next(i for i, line in enumerate(self.lines) if flush in line)
        jump_index = next(i for i, line in enumerate(self.lines) if jump in line)
        remove_index = next(i for i, line in enumerate(self.lines) if remove_guard in line)
        self.assertLess(guard_index, flush_index)
        self.assertLess(flush_index, jump_index)
        self.assertLess(jump_index, remove_index)

    def test_dry_run_is_non_mutating_and_does_not_need_root(self):
        self.assertTrue(self.lines[0].startswith("iptables -N HUNTERAI_EGRESS"))
        self.assertIn("Dry run complete; no firewall changes were made.", self.result.stdout)

    def test_unknown_argument_fails(self):
        result = subprocess.run(
            ["bash", str(SCRIPT), "--apply-now"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Usage:", result.stderr)

    def test_compose_private_network_explicitly_disables_ipv6(self):
        compose = (Path(__file__).resolve().parents[1] / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertRegex(compose, r"(?m)^  private:\n    enable_ipv6: false$")
        self.assertNotRegex(compose, r"(?m)^\\s+enable_ipv6:\\s*true\\s*$")

if __name__ == "__main__":
    unittest.main()
