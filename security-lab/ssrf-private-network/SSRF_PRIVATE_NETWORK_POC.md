# Private-network SSRF PoC report

## Execution status

Tested source commit: `523a3c29e6f4a5bdd5a0e2aa6341f814038d2954` on `investigation/verifier-attack-surface`; the verifier-server crate declares version `1.0.0`. Docker Desktop 29.6.2 became available after launch (Docker CLI 29.8.1, Apple Silicon host, 8 CPUs, 4.8 GiB Docker memory). The repository fixture was generated and the `basic-4` proof passed the local ProveKit CLI verification. The private-network HTTP experiment itself **did not execute**.

The first local container build attempt failed at the existing `tooling/verifier-server/Dockerfile` because it omitted the workspace member `bench-mobile`. A lab-only Dockerfile fixed that workspace resolution. Its build was stopped before local network testing because available host disk fell below 2 GB. The local route test therefore did not execute. The same lab was run on GitHub Actions as described below.

Captured local build output is in `evidence/local-run.log`. The generated proof fixture passed the CLI verification step. Its local hashes are in `evidence/fixture-sha256.txt`. The hosted run produced its own proof and hashes, preserved in the downloaded evidence for run `51423706011`.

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

**Hosted run:** [Run 51423706011](https://github.com/arsh0198/provekit/actions/runs/51423706011), source commit `c869b050fb5b5213d2fd5d9de02752834eb936d0`. The proof-generation step passed and the full Compose job completed. Raw job output and uploaded artifact were downloaded under `evidence/ci-run-51423706011/`.

**Direct test result: confirmed in the simulated lab.** Run ID `49e4900600c3`. The attacker reached verifier health at `2026-12-23T20:08:27.772183Z` (HTTP 200). Direct connect from the attacker to `172.30.241.20:8080` failed with `OSError: [Errno 101] Network unreachable`. It then sent unauthenticated `POST /verify` request ID `private-ssrf-49e4900600c3-direct` with `pkvUrl=http://mock-private:8080/artifact/49e4900600c3-direct/pkv` and `r1csUrl=http://mock-private:8080/artifact/49e4900600c3-direct/r1cs`. The caller got HTTP 500 with generic `INTERNAL_ERROR` at `20:08:27.805384Z`. Independently, the mock recorded:

```text
2026-12-23T20:08:27.788864+00:00 GET /artifact/49e4900600c3-direct/pkv source=172.30.241.10
2026-12-23T20:08:27.802329+00:00 GET /artifact/49e4900600c3-direct/r1cs source=172.30.241.10
```

The matching source address is the verifier’s static private-network address. This proves direct caller-supplied artifact URLs caused the verifier to contact a mock resource that the attacker container could not directly reach.

**Redirect test result: not confirmed in run 51423706011.** The request used `pkvUrl=http://attacker:8081/redirect/49e4900600c3`; the verifier returned HTTP 502 after a 5.018 second fetch error. The redirect server logged no GET and the mock logged no redirect-path request. The likely test-harness issue is that a `docker compose run` one-off container is not reliably reachable via the service DNS alias. The harness now uses the attack-network static IP `172.30.240.20` for the redirect server URL, and a follow-up run is required to establish redirect behavior.

## Assessment

The direct blind SSRF behavior is dynamically confirmed in the simulated topology. It does not establish access to a real service, response-body disclosure to the caller, credential theft, or impact on a production deployment. The caller received a generic error after both artifact GETs; no mock response bytes were returned. Bounty eligibility depends on program scope and deployment exposure. Severity should remain conservative; Medium is not justified solely by a controlled blind request to a mock. Redirect behavior is being retested separately.

## Limitations

Docker service isolation approximates an attacker/verifier/private-resource topology. It proves reachability only inside these test networks and says nothing about outbound controls in a deployment. No production, cloud metadata, real internal, or third-party targets were contacted. The direct result is confirmed; the redirect case requires the follow-up run described above.
