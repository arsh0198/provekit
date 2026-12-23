# ProveKit verifier-server cache impact assessment

## Verdict: NOT EXPLOITABLE / INCONCLUSIVE

The PKV-only cache key and cross-request R1CS reuse are confirmed. The cache is shared by all requests using one server process and configured artifact directory; it has no tenant component. However, in this checkout, the route always returns an internal error before it launches the Go verifier. The separate `r1cs.json` file is not consumed by the Rust verification path, and the only code path that passes it to a consumer is unreachable. Therefore this cache inconsistency does not currently demonstrate incorrect proof acceptance or rejection through `/verify`. The present impact is a latent correctness risk if the disabled recursive-verification path is restored, not a demonstrated security impact.

No claim of poisoning, bypass, false acceptance, or a valid-proof rejection is made.

## Pipeline and artifact use

1. `tooling/verifier-server/src/handlers.rs:169-185` decodes the caller's `np`, then invokes `ArtifactService::prepare_artifacts` with the PKV, R1CS, and optional key URLs.
2. `tooling/verifier-server/src/services/artifact.rs:31-53` computes a cache directory from the PKV URL, downloads missing files, then deserializes `verifier.pkv` into a Rust `Verifier`. `artifact.rs:56-74` hashes only the raw PKV URL with SHA-256. `artifact.rs:86-114` maps the PKV and caller R1CS URLs to fixed names `verifier.pkv` and `r1cs.json` and skips each file whenever that path exists. Optional PK/VK files use the same directory and fixed names (`:116-154,203-223`).
3. `Verifier` itself contains its own R1CS (`provekit/backend/bn254/src/scheme/verifier.rs:14-24`). The native `Verify` implementation uses the R1CS embedded in that verifier object, not the separate `ArtifactPaths::r1cs_file` (`provekit/backend/bn254/src/verify.rs:12-27`).
4. The server route does not call that native `Verify` implementation. `tooling/verifier-server/src/services/verification.rs:40-55` first calls `prepare_gnark_parameters`; that function unconditionally returns `AppError::Internal` at `:70-85`. Consequently `execute_verifier` at `:87+` is unreachable in the current implementation.
5. If reached, `execute_verifier` would pass `paths.r1cs_file` to the external verifier as `--r1cs` (`verification.rs:95-108`). The recursive-verifier CLI reads that path and parses it as JSON (`recursive-verifier/cmd/cli/main.go:93-110`). But the server currently cannot create the required gnark config: `tooling/cli/src/cmd/generate_gnark_inputs.rs:28-37` also unconditionally errors because support for the current zook witness commitment needs a paired update.

## Cache sharing and tenant isolation

The `ArtifactService` is constructed once in `AppState` from `VERIFIER_ARTIFACTS_DIR` (`tooling/verifier-server/src/state.rs:28-45`), and each request reuses it. The cache key takes only `pkv_url`; neither tenant identity nor `metadata.clientId` participates (`artifact.rs:31-39,56-74`; request metadata is only represented in `models.rs:44-59`). The server has no tenant-specific artifact directory in these files. Thus requests with the exact same PKV URL share the same directory in a process (and across processes if they share the configured filesystem path).

This is cross-request interference at the storage layer. The passing loopback test confirms the specific sequence in which Request A caches R1CS A and Request B's R1CS B URL is not fetched. It does not establish an effect on a proof decision.

## Consequence analysis

| Possible consequence | Assessment for current checkout | Reason |
| --- | --- | --- |
| Incorrect verification result | Not demonstrated; current endpoint produces no verification result | It fails before launching the verifier. Native verifier uses the R1CS embedded in PKV. |
| Invalid proof accepted | Not demonstrated; no path reaches a successful verifier result | Request processing fails in `prepare_gnark_parameters` first. |
| Valid proof rejected because stale R1CS is used | Not demonstrated in the current route | The separate cached R1CS is not read before the unconditional error. If the Go path is restored, mismatched R1CS may be a correctness issue, but acceptance/rejection behavior must be tested then. |
| Cross-request / cross-tenant interference | Confirmed at cache/file selection level, conditional on same exact PKV URL and shared process/storage | Same URL hash selects shared directory; there is no tenant key. The existing cache test is direct route evidence. |
| Harmless cache inconsistency | Current demonstrated effect is limited to wrong/stale cached file and skipped GET | No current verifier consumer or meaningful proof result has been demonstrated. It can still affect future code or other consumers sharing the directory. |

## Stronger local experiment

Added a focused loopback experiment at `tooling/verifier-server/tests/cache_impact_harness.py`. It uses the repository's own `noir-examples/basic-4` and `Prover.toml` to generate a real PKV and proof, then verifies that proof with the repository CLI before sending it to the actual server. `tooling/verifier-server/examples/proof_to_json.rs` converts that generated `.np` file to the JSON `np` shape consumed by `/verify`.

The experiment makes three requests:

1. Request A: shared PKV URL P plus R1CS URL A.
2. Request B: exact same PKV URL P plus different R1CS URL B.
3. Clean-cache baseline: identical PKV bytes at a distinct PKV URL plus R1CS URL B.

Both mock servers bind only to `127.0.0.1`. The test logs concrete request JSON, UTC times, each mock GET, SHA-256 for served bodies and cached files, exact cache directory paths, HTTP response bodies, and server logs. It asserts that Request A fetches PKV/A, Request B fetches neither URL, and the clean baseline fetches PKV/B. Each case uses a fresh temporary artifact root for the run, and the script removes it in `finally`.

**R1CS fixture limitation:** This repository has no checked-in standalone R1CS JSON fixture for the recursive verifier, and its exporter currently errors unconditionally (`generate_gnark_inputs.rs:28-37`). The focused experiment therefore uses two distinct small loopback marker bodies for the separate R1CS URLs. This is sufficient to measure cache selection and prove the route does not reach that artifact's consumer; it is not a valid gnark R1CS and cannot establish how the Go verifier would decide a proof if the blocked path were enabled. The PKV and proof are real valid artifacts generated from the repository example.

## Execution instructions

The reproducible hosted workflow is `.github/workflows/ssrf-route-loopback.yml`. From the dedicated investigation branch, run:

```sh
gh workflow run ssrf-route-loopback.yml --ref investigation/cache-impact
gh run list --workflow ssrf-route-loopback.yml --branch investigation/cache-impact
```

Open the resulting run and download the `verifier-cache-impact-log` artifact. The workflow builds the actual server and CLI, runs `prepare`, `prove`, and `verify` for `noir-examples/basic-4`, converts the proof to JSON, then runs the local-only cache experiment. No endpoint outside the hosted runner's loopback is contacted.

Equivalent fixture commands from the repository root:

```sh
mkdir -p target/cache-impact-fixtures
cargo build --release --locked -p verifier-server -p provekit-cli
cargo build --release --locked -p verifier-server --example proof_to_json
cargo run --release --locked -p provekit-cli -- prepare noir-examples/basic-4 \
  --pkp target/cache-impact-fixtures/basic-4.pkp \
  --pkv target/cache-impact-fixtures/basic-4.pkv
cargo run --release --locked -p provekit-cli -- prove \
  --prover target/cache-impact-fixtures/basic-4.pkp \
  --input noir-examples/basic-4/Prover.toml \
  --out target/cache-impact-fixtures/basic-4.np
cargo run --release --locked -p provekit-cli -- verify \
  --verifier target/cache-impact-fixtures/basic-4.pkv \
  --proof target/cache-impact-fixtures/basic-4.np
cargo run --release --locked -p verifier-server --example proof_to_json -- \
  target/cache-impact-fixtures/basic-4.np \
  > target/cache-impact-fixtures/basic-4-proof.json
python3 tooling/verifier-server/tests/cache_impact_harness.py \
  target/release/verifier-server \
  target/cache-impact-fixtures/basic-4.pkv \
  target/cache-impact-fixtures/basic-4-proof.json
```

## Evidence status and confidence

The prior route-level cache run is [GitHub Actions run #4](https://github.com/arsh0198/provekit/actions/runs/51384328239), but it used the pre-alias commit and only used invalid verifier bytes. It confirms cache download behavior as described by the user, not verification impact.

The stronger experiment is prepared in this local investigation branch, but it has not been executed here: this environment has no `cargo` binary. Therefore the generated valid-fixture route results, hashes, and logs are not available yet. Source confidence is high that the current route stops before external verification; dynamic confidence about the valid-fixture request sequence awaits the workflow run. The verdict remains **NOT EXPLOITABLE / INCONCLUSIVE** pending that execution, and the test itself cannot prove downstream R1CS mismatch semantics while the exporter is disabled.
