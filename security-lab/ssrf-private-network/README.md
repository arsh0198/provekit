# ProveKit private-network SSRF lab

This lab tests whether an unauthenticated `/verify` caller can make the verifier issue artifact GET requests to a resource on a second, simulated private network. Both Compose networks are `internal: true`; no service publishes a host port. It sends two requests total and uses only a harmless local mock.

## Topology

```text
attacker (172.30.240.20) ── attack_net [internal] ── verifier (172.30.240.10)
                                                           │
                                    private_net [internal] ─┘
                                                           │
                                             mock-private (172.30.241.20)
```

The attacker runner is not attached to `private_net`. The verifier is attached to both networks. The mock records UTC timestamp, method, request path, and source IP to `evidence/mock-service.jsonl`. The attacker runner also records a direct-connect negative control and each `/verify` response.

## Local execution

Prerequisites: Docker Engine/Compose, Rust toolchain in `rust-toolchain.toml`, and the repository build dependencies.

From the repository root:

```bash
./security-lab/ssrf-private-network/run_lab.sh
```

The script first prepares, proves, and verifies the repository's `noir-examples/basic-4` fixture. It then starts the two-network lab, records evidence, and removes only its uniquely named Compose project and volumes on normal completion. The script writes under `security-lab/ssrf-private-network/evidence/` and `fixtures/`.

To clean generated fixture and evidence files after reviewing them:

```bash
rm -rf security-lab/ssrf-private-network/fixtures security-lab/ssrf-private-network/evidence
```

## Hosted-runner execution

Dispatch **Isolated verifier private-network SSRF PoC** from the Actions tab, or push a change to this lab/workflow on `investigation/verifier-attack-surface`. The workflow builds a valid proof, runs the Compose lab on a disposable Ubuntu runner, and uploads raw evidence as `ssrf-private-network-evidence-<run-id>`. The workflow uses no production endpoint. GitHub Actions is used only as the build/execution host.

## Expected interpretation

The negative control should fail to connect from the attacker container to `172.30.241.20:8080`. The direct test should produce unique `/artifact/<run-id>-direct/pkv` and `/r1cs` GETs in the mock log. The redirect test should make the attacker-facing runner return a 302 to `mock-private`; a corresponding `-redirect/pkv` mock GET demonstrates that the verifier followed the redirect. The mock's source IP should be `172.30.241.10`, the verifier's private-network address.

The verifier can return HTTP 500 after fetching artifacts because its later gnark parameter export path is unsupported for this witness commitment mode. That failure does not invalidate independently recorded GET evidence. GET evidence demonstrates blind server-side request capability only; it does not show that the `/verify` caller can read the mock response body.

No real internal network, cloud metadata service, credential, or external redirect target is used. If an IP subnet conflicts with the host's Docker networks, change both `ipam` subnet ranges and matching static addresses in `attacker_runner.py` before running.
