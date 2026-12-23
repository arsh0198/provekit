# Private-network SSRF PoC report

## Execution status

Tested source commit: `523a3c29e6f4a5bdd5a0e2aa6341f814038d2954` on `investigation/verifier-attack-surface`; the verifier-server crate declares version `1.0.0`. Docker Desktop 29.6.2 became available after launch (Docker CLI 29.8.1, Apple Silicon host, 8 CPUs, 4.8 GiB Docker memory). The repository fixture was generated and the `basic-4` proof passed the local ProveKit CLI verification. The private-network HTTP experiment itself **did not execute**.

The first container build attempt failed at the existing `tooling/verifier-server/Dockerfile` because it omitted the workspace member `bench-mobile`. A test-only Dockerfile was added to the lab and narrowed to the needed workspace directories. Its second build began compiling, but was stopped before the network test because available host disk fell below 2 GB. No attacker request reached the verifier and no mock GET evidence exists. This is an incomplete run, not a pass or a negative test result. GitHub Actions is the next execution path; the workflow is present locally but has not been pushed or dispatched.

Captured local build output is in `evidence/local-run.log`. The generated proof fixture passed the CLI verification step. Its current hashes are in `evidence/fixture-sha256.txt`: PKV `650395e47a4e52e68012d3b1cb6b8cfa45e22392f8d1f550a933727e6ff2307b`, NP `b753ea2bf73209f50fca398a18504491cb0ce31d2492c7d70fa7447423ed7619`, and JSON proof `1db3ff100f4c0c0086f656415fbd2517727659c2656ac094934a074e47f4069d`.

## Topology

```text
attacker (172.30.240.20) ── attack_net [internal] ── verifier (172.30.240.10)
                                                           │
                                    private_net [internal] ─┘
                                                           │
                                             mock-private (172.30.241.20)
```

The attacker container is not a member of `private_net`; the verifier is. Neither service publishes a port. The mock is synthetic and contains only a locally generated basic-4 PKV, a tiny `{}` R1CS response, and a harmless marker endpoint.

## Reproduction

Run locally with Docker available:

```bash
./security-lab/ssrf-private-network/run_lab.sh
```

Or dispatch `.github/workflows/ssrf-private-network-poc.yml` on the investigation branch. The hosted workflow builds and locally verifies a valid `basic-4` proof, runs the Compose experiment, and uploads attacker output, verifier logs, mock request records, fixture JSON, and hashes.

## Source path

`tooling/verifier-server/src/handlers.rs` decodes `np` at lines 169–174 and calls `prepare_artifacts` with the request's `pkv_url` and `r1cs_url` at lines 176–185. In `services/artifact.rs`, each missing artifact is passed to `download_file` at lines 86–102, and the function calls `reqwest::get(url)` at lines 158 onward. This means a valid proof encoding is needed to reach the URL fetch.

The intended JSON has `pkvUrl`, `r1csUrl`, and `np` (the serialized Provekit proof); optional URL and metadata fields are omitted. The script generates `np` from a repository example and uses fresh URL paths to avoid cache false positives. The HTTP client is called via `reqwest::get`, whose default client follows redirects; the second test redirects from the attacker container to the private mock.

## Tests and evidence

Two low-volume requests are made:

1. Direct artifact URLs to `http://mock-private:8080/artifact/<run-id>-direct/{pkv,r1cs}`.
2. A PKV URL to `http://attacker:8081/redirect/<run-id>`, which returns a 302 to the private mock, plus a direct R1CS URL with the same redirect-test run ID.

The attacker first tries a direct TCP connection to the private mock IP. A correct isolation result is a connection failure. Each mock GET log entry contains UTC timestamp, path, and source address. The verifier's private source address is statically set to `172.30.241.10`; the attacker is `172.30.240.20`. Workflow output and files are retained in the uploaded evidence artifact.

**Observed test result:** Proof generation and the local baseline verification succeeded. The private-network test did not run because the local container build was interrupted to avoid exhausting disk. Direct-connect and mock-service results are therefore unavailable; hosted-runner evidence is pending.

## Assessment

If the workflow records the expected mock GETs from `172.30.241.10` while the attacker negative control fails, that establishes blind private-network SSRF reachability in this simulated Docker topology. It does not establish access to a real service, response-body disclosure to the caller, credential theft, or impact on a production deployment. The verifier's later verification stage may return HTTP 500 after artifact downloads; that is not evidence of data disclosure.

If a later run records the expected mock GETs from `172.30.241.10` while the attacker negative control fails, that would establish blind reachability in the simulated topology. At present no such behavior is dynamically confirmed by this lab. Bounty eligibility would also depend on program scope and deployment exposure. Severity should remain conservative; Medium is not justified solely by a controlled blind request to a mock.

## Limitations

Docker service isolation approximates an attacker/verifier/private-resource topology. It can prove reachability only inside the test networks and says nothing about outbound controls in a deployment. No production, cloud metadata, real internal, or third-party targets were contacted. The local route test did not execute; update this assessment only from actual workflow evidence.
