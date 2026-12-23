# Private-network SSRF PoC report

## Execution status

Tested application source: `523a3c29e6f4a5bdd5a0e2aa6341f814038d2954`; corrected lab harness was committed as `e0b41a489ca73a51bc2d7ff3e00fdfcc536a6f0a` on `investigation/verifier-attack-surface`. The verifier-server crate declares version `1.0.0`. Docker Desktop 29.6.2 became available after launch (Docker CLI 29.8.1, Apple Silicon host, 8 CPUs, 4.8 GiB Docker memory). The repository fixture was generated and the `basic-4` proof passed local CLI verification. The local private-network HTTP experiment did not execute because the verifier image build was stopped when host disk fell below 2 GB. The hosted experiment did execute and passed as described below.

The first local container build attempt failed at the existing `tooling/verifier-server/Dockerfile` because it omitted the workspace member `bench-mobile`. A lab-only Dockerfile fixed that workspace resolution. Its build was stopped before local network testing because available host disk fell below 2 GB. The local route test therefore did not execute. The same lab was run on GitHub Actions as described below.

Captured local build output is in `evidence/local-run.log`. The hosted job logs and downloaded evidence artifacts for runs `51423706011` and `51427331199` are preserved under `evidence/ci-run-<run-id>/`. Each run generated and CLI-verified a fresh proof and saved fixture hashes.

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
2. A PKV URL to `http://172.30.240.20:8081/redirect/<run-id>`, which returns a 302 to the private mock, plus a direct R1CS URL with the same redirect-test run ID.

The attacker first tries a direct TCP connection to the private mock IP. A correct isolation result is a connection failure. Each mock GET log entry contains UTC timestamp, path, and source address. The verifier's private source address is statically set to `172.30.241.10`; the attacker is `172.30.240.20`. Workflow output and files are retained in the uploaded evidence artifact.

**Hosted runs:** [Run 51423706011](https://github.com/arsh0198/provekit/actions/runs/51423706011) used commit `c869b050fb5b5213d2fd5d9de02752834eb936d0`. [Run 51427331199](https://github.com/arsh0198/provekit/actions/runs/51427331199) used commit `e0b41a489ca73a51bc2d7ff3e00fdfcc536a6f0a`. Both proof-generation steps and full Compose jobs passed. Raw job outputs and uploaded evidence artifacts were downloaded under the matching `evidence/ci-run-<run-id>/` directories.

**Direct test result: confirmed in the simulated lab.** Run ID `49e4900600c3`. The attacker reached verifier health at `2026-12-23T20:08:27.772183Z` (HTTP 200). Direct connect from the attacker to `172.30.241.20:8080` failed with `OSError: [Errno 101] Network unreachable`. It then sent unauthenticated `POST /verify` request ID `private-ssrf-49e4900600c3-direct` with `pkvUrl=http://mock-private:8080/artifact/49e4900600c3-direct/pkv` and `r1csUrl=http://mock-private:8080/artifact/49e4900600c3-direct/r1cs`. The caller got HTTP 500 with generic `INTERNAL_ERROR` at `20:08:27.805384Z`. Independently, the mock recorded:

```text
2026-12-23T20:08:27.788864+00:00 GET /artifact/49e4900600c3-direct/pkv source=172.30.241.10
2026-12-23T20:08:27.802329+00:00 GET /artifact/49e4900600c3-direct/r1cs source=172.30.241.10
```

The matching source address is the verifier’s static private-network address. This proves direct caller-supplied artifact URLs caused the verifier to contact a mock resource that the attacker container could not directly reach. The exact direct response body was `{"error":{"code":"INTERNAL_ERROR","message":"Internal server error","timestamp":"2026-12-23T20:08:27.804830359+00:00"}}`.

**Redirect test result: confirmed in run 51427331199.** Run ID `734d18d1de47`. The unauthenticated request ID `private-ssrf-734d18d1de47-redirect` used `pkvUrl=http://172.30.240.20:8081/redirect/734d18d1de47`; the attack-facing runner logged a 302 to `http://mock-private:8080/artifact/734d18d1de47-redirect/pkv` at `2026-12-23T20:25:31.818329Z`. The verifier then fetched that PKV and R1CS from the mock, which logged:

```text
2026-12-23T20:25:31.819250+00:00 GET /artifact/734d18d1de47-redirect/pkv source=172.30.241.10
2026-12-23T20:25:31.831761+00:00 GET /artifact/734d18d1de47-redirect/r1cs source=172.30.241.10
```

The caller got HTTP 500 at `2026-12-23T20:25:31.833882Z`, after both GETs, with response body `{"error":{"code":"INTERNAL_ERROR","message":"Internal server error","timestamp":"2026-12-23T20:25:31.833608625+00:00"}}`. The redirect destination was reached by the verifier; the attacker container itself remained isolated from the mock.

## Assessment

Direct and redirect-based blind SSRF behavior are dynamically confirmed in the simulated topology. They do not establish access to a real service, response-body disclosure to the caller, credential theft, or impact on a production deployment. In both requests, the caller received a generic error after both artifact GETs; no mock response bytes were returned. Bounty eligibility depends on program scope and deployment exposure. Severity should remain conservative; Medium is not justified solely by this controlled blind request to a mock.

## Limitations

Docker service isolation approximates an attacker/verifier/private-resource topology. It proves reachability only inside these test networks and says nothing about outbound controls in a deployment. No production, cloud metadata, real internal, or third-party targets were contacted. Both direct and redirect cases are confirmed only against the harmless mock.
