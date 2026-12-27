import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "apply-hunterai-egress-firewall.sh"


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
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10",
            "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
            "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
        ):
            self.assertIn(f"-A HUNTERAI_EGRESS -d {cidr} -j DROP", output)

    def test_does_not_allow_compose_subnet_as_an_egress_exception(self):
        output = "\n".join(self.lines)
        self.assertNotIn("-A HUNTERAI_EGRESS -d 172.30.0.0/24 -j ACCEPT", output)
        self.assertIn("-A HUNTERAI_EGRESS -d 172.16.0.0/12 -j DROP", output)

    def test_allows_established_and_public_web_only_then_default_denies(self):
        output = "\n".join(self.lines)
        self.assertIn("-A HUNTERAI_EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", output)
        self.assertIn("-A HUNTERAI_EGRESS -p tcp -m multiport --dports 80,443 -j ACCEPT", output)
        self.assertIn("-A HUNTERAI_EGRESS -j DROP", output)
        self.assertIn("-I DOCKER-USER 1 -s 172.30.0.3/32 -j HUNTERAI_EGRESS", output)
        self.assertIn("Dry run complete; no firewall changes were made.", output)

    def test_private_destination_denies_precede_established_accept(self):
        private_deny = next(i for i, line in enumerate(self.lines) if "-d 10.0.0.0/8 -j DROP" in line)
        established_accept = next(i for i, line in enumerate(self.lines) if "--ctstate ESTABLISHED,RELATED -j ACCEPT" in line)
        self.assertLess(private_deny, established_accept)

    def test_rebuild_guard_is_installed_before_flush_and_removed_after_policy_jump(self):
        guard = "-I DOCKER-USER 1 -s 172.30.0.3/32 -m comment --comment HUNTERAI_EGRESS_REBUILD_GUARD -j DROP"
        flush = "iptables -F HUNTERAI_EGRESS"
        jump = "-I DOCKER-USER 1 -s 172.30.0.3/32 -j HUNTERAI_EGRESS"
        remove_guard = "-D DOCKER-USER -s 172.30.0.3/32 -m comment --comment HUNTERAI_EGRESS_REBUILD_GUARD -j DROP"
        indexes = [
            next(i for i, line in enumerate(self.lines) if needle in line)
            for needle in (guard, flush, jump, remove_guard)
        ]
        self.assertEqual(indexes, sorted(indexes))

    def test_apply_repositions_an_existing_guard_before_rebuilding_policy(self):
        if os.geteuid() != 0 and shutil.which("sudo") is None:
            self.skipTest("requires root or passwordless sudo to exercise the apply path")
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            fake = temp / "iptables"
            log = temp / "iptables.log"
            guard_state = temp / "guard-present"
            guard_state.touch()
            fake.write_text(
                "#!/usr/bin/env bash\n"
                f'printf "%s\\n" "$*" >> "{log}"\n'
                'if [[ "$1" == "-N" ]]; then exit 1; fi\n'
                'if [[ "$1" == "-S" && "$2" == "DOCKER-USER" ]]; then exit 0; fi\n'
                'if [[ "$1" == "-C" ]]; then\n'
                f'  if [[ "$*" == *HUNTERAI_EGRESS_REBUILD_GUARD* && -f "{guard_state}" ]]; then exit 0; fi\n'
                '  exit 1\n'
                "fi\n"
                f'if [[ "$1" == "-I" && "$*" == *HUNTERAI_EGRESS_REBUILD_GUARD* ]]; then touch "{guard_state}"; fi\n'
                f'if [[ "$1" == "-D" && "$*" == *HUNTERAI_EGRESS_REBUILD_GUARD* ]]; then rm -f "{guard_state}"; fi\n'
                "exit 0\n",
                encoding="utf-8",
            )
            fake.chmod(0o755)
            command = ["bash", str(SCRIPT)]
            env = os.environ.copy()
            env["IPTABLES_BIN"] = str(fake)
            if os.geteuid() != 0:
                command = ["sudo", "-n", "env", f"IPTABLES_BIN={fake}", *command]
            result = subprocess.run(command, capture_output=True, text=True, env=env, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(log.exists(), "mock iptables was not invoked")
            calls = log.read_text(encoding="utf-8").splitlines()
            guard_insert = next(i for i, call in enumerate(calls) if call.startswith("-I DOCKER-USER 1") and "HUNTERAI_EGRESS_REBUILD_GUARD" in call)
            chain_flush = next(i for i, call in enumerate(calls) if call == "-F HUNTERAI_EGRESS")
            policy_jump = next(i for i, call in enumerate(calls) if call.startswith("-I DOCKER-USER 1") and call.endswith("-j HUNTERAI_EGRESS"))
            guard_remove = next(i for i, call in enumerate(calls) if call.startswith("-D DOCKER-USER") and "HUNTERAI_EGRESS_REBUILD_GUARD" in call)
            self.assertLess(guard_insert, chain_flush)
            self.assertLess(chain_flush, policy_jump)
            self.assertLess(policy_jump, guard_remove)
            self.assertFalse(guard_state.exists())

    def test_failed_rebuild_keeps_drop_guard_installed(self):
        if os.geteuid() != 0 and shutil.which("sudo") is None:
            self.skipTest("requires root or passwordless sudo to exercise the apply path")
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            fake = temp / "iptables"
            log = temp / "iptables.log"
            guard_state = temp / "guard-present"
            fake.write_text(
                "#!/usr/bin/env bash\\n"
                f'printf "%s\\\\n" "$*" >> "{log}"\\n'
                'if [[ "$1" == "-N" ]]; then exit 1; fi\\n'
                'if [[ "$1" == "-S" ]]; then exit 0; fi\\n'
                f'if [[ "$1" == "-I" && "$*" == *HUNTERAI_EGRESS_REBUILD_GUARD* ]]; then touch "{guard_state}"; fi\\n'
                'if [[ "$1" == "-F" ]]; then exit 42; fi\\n'
                "exit 0\\n",
                encoding="utf-8",
            )
            fake.chmod(0o755)
            command = ["bash", str(SCRIPT)]
            env = os.environ.copy()
            env["IPTABLES_BIN"] = str(fake)
            if os.geteuid() != 0:
                command = ["sudo", "-n", "env", f"IPTABLES_BIN={fake}", *command]
            result = subprocess.run(command, capture_output=True, text=True, env=env, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(guard_state.exists(), "DROP guard must remain after a failed rebuild")
            calls = log.read_text(encoding="utf-8").splitlines()
            guard_insert = next(i for i, call in enumerate(calls) if call.startswith("-I DOCKER-USER 1") and "HUNTERAI_EGRESS_REBUILD_GUARD" in call)
            chain_flush = next(i for i, call in enumerate(calls) if call == "-F HUNTERAI_EGRESS")
            self.assertLess(guard_insert, chain_flush)
            self.assertFalse(any(call.startswith("-D DOCKER-USER") and "HUNTERAI_EGRESS_REBUILD_GUARD" in call for call in calls))

    def test_dry_run_is_non_mutating_and_does_not_need_root(self):
        self.assertTrue(self.lines[0].startswith("iptables -N HUNTERAI_EGRESS"))
        self.assertIn("Dry run complete; no firewall changes were made.", self.result.stdout)

    def test_unknown_argument_fails(self):
        result = subprocess.run(["bash", str(SCRIPT), "--apply-now"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("Usage:", result.stderr)

    def test_compose_private_network_explicitly_disables_ipv6(self):
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("    enable_ipv6: false\n", compose)
        self.assertNotIn("    enable_ipv6: true\n", compose)


if __name__ == "__main__":
    unittest.main()
