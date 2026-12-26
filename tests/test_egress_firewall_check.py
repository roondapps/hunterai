import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check-hunterai-egress-firewall.sh"
CHAIN = "HUNTERAI_EGRESS"
HOOK = "-A DOCKER-USER -s 172.30.0.3/32 -j HUNTERAI_EGRESS"
CIDRS = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
    "240.0.0.0/4", "255.255.255.255/32",
)

def expected_rules():
    return (
        [f"-A {CHAIN} -d {cidr} -j DROP" for cidr in CIDRS]
        + [
            f"-A {CHAIN} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            f"-A {CHAIN} -p tcp -m multiport --dports 80,443 -j ACCEPT",
            f"-A {CHAIN} -j DROP",
        ]
    )

class EgressFirewallCheckTests(unittest.TestCase):
    def run_check(self, rules, hook_present=True, docker_user_rules=None):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            fake_iptables = temp / "iptables"
            rules_file = temp / "rules.txt"
            hook_file = temp / "docker-user.txt"
            rules_file.write_text("\n".join(rules) + "\n", encoding="utf-8")
            if docker_user_rules is None:
                docker_user_rules = [HOOK, "-A DOCKER-USER -j RETURN"]
            hook_file.write_text("\n".join(docker_user_rules) + "\n", encoding="utf-8")
            fake_iptables.write_text(
                "#!/usr/bin/env bash\n"
                'if [[ "$1" == "-C" ]]; then\n'
                f"  exit {0 if hook_present else 1}\n"
                "fi\n"
                'if [[ "$1" == "-S" && "$2" == "DOCKER-USER" ]]; then\n'
                '  cat "$MOCK_HOOK_FILE"\n'
                "  exit 0\n"
                "fi\n"
                'if [[ "$1" == "-S" && "$2" == "HUNTERAI_EGRESS" ]]; then\n'
                '  cat "$MOCK_RULES_FILE"\n'
                "  exit 0\n"
                "fi\n"
                "exit 2\n",
                encoding="utf-8",
            )
            fake_iptables.chmod(0o755)
            env = os.environ.copy()
            env["IPTABLES_BIN"] = str(fake_iptables)
            env["MOCK_RULES_FILE"] = str(rules_file)
            env["MOCK_HOOK_FILE"] = str(hook_file)
            return subprocess.run(
                ["bash", str(SCRIPT)], capture_output=True, text=True, env=env, check=False
            )

    def test_accepts_exact_expected_live_policy_and_first_hook(self):
        result = self.run_check(expected_rules())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("first-position DOCKER-USER hook", result.stdout)
        self.assertIn("read-only", result.stdout)

    def test_fails_when_docker_user_hook_is_missing(self):
        result = self.run_check(expected_rules(), hook_present=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DOCKER-USER does not contain", result.stderr)

    def test_fails_when_hook_is_not_first(self):
        result = self.run_check(
            expected_rules(),
            docker_user_rules=["-A DOCKER-USER -j RETURN", HOOK],
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must be the first DOCKER-USER rule", result.stderr)

    def test_fails_when_chain_rule_order_is_changed(self):
        rules = expected_rules()
        rules[0], rules[-1] = rules[-1], rules[0]
        result = self.run_check(rules)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from the expected policy", result.stderr)

    def test_fails_when_unexpected_allow_rule_is_present(self):
        rules = expected_rules()
        rules.insert(0, f"-A {CHAIN} -d 172.30.0.0/24 -j ACCEPT")
        result = self.run_check(rules)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected 19 chain rules", result.stderr)

if __name__ == "__main__":
    unittest.main()
