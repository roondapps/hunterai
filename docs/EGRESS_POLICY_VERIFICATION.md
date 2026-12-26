# HunterAI live egress policy verification (Phase 22)

After applying the optional IPv4 egress firewall policy, run the read-only verifier on the Docker host:

~~~bash
sudo bash scripts/check-hunterai-egress-firewall.sh
~~~

The verifier checks that the Docker DOCKER-USER hook for app address 172.30.0.3 exists and that the HUNTERAI_EGRESS chain exactly matches the expected ordered deny/allow rules. It makes no firewall changes.

A nonzero exit means the hook is missing, the chain is unavailable, or the active rules differ from the expected policy. Inspect the live rules before changing them:

~~~bash
sudo iptables -S DOCKER-USER
sudo iptables -S HUNTERAI_EGRESS
~~~

The Compose `private` network explicitly sets `enable_ipv6: false`; a regression test protects that setting. This prevents the app from receiving IPv6 connectivity through this Compose network. If IPv6 is enabled later, implement and validate a corresponding IPv6 egress policy before deployment. This check validates IPv4 rule presence and ordering only. It does not prove provider reachability, IPv6 filtering, persistence after Docker/host restart, or application-level behavior. It is not a substitute for a controlled deployment test. CI uses a mocked iptables command and never changes host firewall state.
