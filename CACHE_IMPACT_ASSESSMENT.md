# ProveKit verifier-server cache impact assessment

## Verdict: NOT EXPLOITABLE / INCONCLUSIVE

The PKV-only cache key and cross-request R1CS reuse are confirmed. The stronger valid-proof run completed successfully on GitHub Actions run #6, commit `268875cb83ded428e18d7121987965af3079b314`. It established artifact selection and a clean-cache baseline, but it did not establish a verification decision: all three HTTP requests returned the same generic 500 after PKV deserialization, before the unavailable gnark parameter generation could launch the Go verifier. The cache is shared by all requests using one server process and configured artifact directory; it has no tenant component. However, in this checkout, the route always returns an internal error before it launches the Go verifier. The separate `r1cs.json` file is not consumed by the Rust verification path, and the only code path that passes it to a consumer is unreachable. Therefore this cache inconsistency does not currently demonstrate incorrect proof acceptance or rejection through `/verify`. The present impact is a latent correctness risk if the disabled recursive-verification path is restored, not a demonstrated security impact.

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

## Route-level evidence (GitHub Actions run #6)

Run: [verifier-server cache impact experiment, run #6](https://github.com/arsh0198/provekit/actions/runs/51386413375), branch `investigation/cache-impact`, commit `268875cb83ded428e18d7121987965af3079b314`. The workflow completed successfully. Its uploaded full log is available as the `verifier-cache-impact-log` artifact from that run.

The workflow generated `noir-examples/basic-4` artifacts using the repository CLI and successfully ran the CLI verifier before the route test. Fixture sizes and SHA-256 values:

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `basic-4.pkv` | 823 | `650395e47a4e52e68012d3b1cb6b8cfa45e22392f8d1f550a933727e6ff2307b` |
| `basic-4-proof.json` | — | `0eb7ea373eac45bc5c685f91e07265578ad32db459663e5dda0243274e579bb0` |
| R1CS marker A | 44 | `eee915ce1dd1a00b4ef84bc36381f7b19378e048732068548eff09b06091baec` |
| R1CS marker B | 44 | `c3954924f441bf82217da88529d17bc999b761aaa75090c4347d6dc9c7e05197` |

Each POST used `Content-Type: application/json` and the following exact field shape (the `np` value was the same valid proof JSON in all requests; its full bytes are represented by the proof JSON SHA-256 above and retained in the uploaded workflow log):

```json
{"pkvUrl":"<case-specific loopback URL>","r1csUrl":"<case-specific loopback URL>","np":<basic-4 proof JSON>,"metadata":{"requestId":"<case>"}}
```

Loopback URLs and observations (timestamps UTC):

| Case | Started | `pkvUrl` | `r1csUrl` | Mock GETs | `/verify` result |
| --- | --- | --- | --- | --- | --- |
| Request A | 2026-12-23T17:01:13.486Z | `http://127.0.0.1:34779/shared.pkv` | `http://127.0.0.1:34779/r1cs-A.json` | server 1: `/shared.pkv` at `17:01:13.502Z`, 823 B, PKV hash above; `/r1cs-A.json` at `17:01:13.510Z`, 44 B, marker A hash. server 2: none. | HTTP 500 at `17:01:13.511636286Z`; `{"error":{"code":"INTERNAL_ERROR","message":"Internal server error","timestamp":"2026-12-23T17:01:13.511636286+00:00"}}` |
| Request B, stale cache | 2026-12-23T17:01:13.511Z | `http://127.0.0.1:34779/shared.pkv` (same exact PKV URL) | `http://127.0.0.1:32807/r1cs-B.json` | server 1: none; server 2: none. The server logs `R1CS already exists in cache` for the shared cache path. | HTTP 500 at `17:01:13.514891549Z`; `{"error":{"code":"INTERNAL_ERROR","message":"Internal server error","timestamp":"2026-12-23T17:01:13.514891549+00:00"}}` |
| Clean-cache baseline | 2026-12-23T17:01:13.515Z | `http://127.0.0.1:34779/clean-baseline.pkv` (same PKV bytes, distinct URL) | `http://127.0.0.1:32807/r1cs-B.json` | server 1: `/clean-baseline.pkv` at `17:01:13.526Z`, 823 B, same PKV hash; server 2: `/r1cs-B.json` at `17:01:13.533Z`, 44 B, marker B hash. | HTTP 500 at `17:01:13.534614048Z`; `{"error":{"code":"INTERNAL_ERROR","message":"Internal server error","timestamp":"2026-12-23T17:01:13.534614048+00:00"}}` |

The actual temporary artifact root was `/tmp/provekit-cache-impact-ryzc0z16`. The shared PKV URL hashed to cache key `1fc7b2c767abf194de4be6763e911af908812ca80196a0a9377f015490ee27b0`, yielding `.../1fc7b2c767abf194de4be6763e911af908812ca80196a0a9377f015490ee27b0`. The clean-baseline PKV URL hashed to `c542fb7eb7c570afd94b9cf9b823187689437cc7c3a28508e8d6a4006a3083ef`, yielding the corresponding distinct directory.

At the end, cached `verifier.pkv` was the same PKV hash in both directories. Shared `r1cs.json` was marker A hash `eee915...91baec`; clean-baseline `r1cs.json` was marker B hash `c39549...05197`. The harness printed `ASSERTIONS=PASS (download/cache facts only)` and `CACHE_CLEANUP=done`; its temporary directory was removed. This directly confirms the stale R1CS selection and proves the clean-cache baseline fetches B.

The route logs show that the real proof JSON was decoded and the PKV was loaded successfully for all three requests. They then returned generic 500 responses. In source, the next verification stage calls an implementation that unconditionally errors before launching the Go verifier (see `tooling/verifier-server/src/services/verification.rs:40-55,70-85`). So the valid proof’s successful CLI verification is fixture validation only, not evidence that `/verify` accepted it. Also, the two R1CS bodies are intentionally distinct marker data, not valid gnark R1CS files, because the repository’s R1CS export path is disabled; no claim is made about what the Go verifier would decide if that path were restored.

## Evidence status and confidence

The earlier [GitHub Actions run #4](https://github.com/arsh0198/provekit/actions/runs/51384328239) established the cache alias with invalid verifier bytes. The stronger [run #6](https://github.com/arsh0198/provekit/actions/runs/51386413375) adds a valid repository PKV and proof, verifies the proof with the CLI, demonstrates the stale-cache and clean-cache download/hash outcomes, and confirms the route still fails before an actual proof decision. Confidence is high for the cache inconsistency and current route control flow. Whether stale R1CS could cause acceptance or rejection in a restored Go verification path remains untested and inconclusive.
