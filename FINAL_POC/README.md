# Final local-only verifier-server PoCs

These scripts run the actual `verifier-server` binary against Python mock HTTP servers bound to `127.0.0.1`. They use repository-generated `noir-examples/basic-4` PKV and proof fixtures. The artifact directory is temporary and removed at process exit. No script contains a non-loopback target.

## Build and fixtures

From the repository root:

```sh
cargo build --release --locked -p verifier-server -p provekit-cli
cargo build --release --locked -p verifier-server --example proof_to_json
mkdir -p target/cancellation-test-fixtures
cargo run --release --locked -p provekit-cli -- prepare noir-examples/basic-4 \
  --pkp target/cancellation-test-fixtures/basic-4.pkp \
  --pkv target/cancellation-test-fixtures/basic-4.pkv
cargo run --release --locked -p provekit-cli -- prove \
  --prover target/cancellation-test-fixtures/basic-4.pkp \
  --input noir-examples/basic-4/Prover.toml \
  --out target/cancellation-test-fixtures/basic-4.np
cargo run --release --locked -p provekit-cli -- verify \
  --verifier target/cancellation-test-fixtures/basic-4.pkv \
  --proof target/cancellation-test-fixtures/basic-4.np
cargo run --release --locked -p verifier-server --example proof_to_json -- \
  target/cancellation-test-fixtures/basic-4.np \
  > target/cancellation-test-fixtures/basic-4-proof.json
```

Run the one-request-pair post-timeout check and bounded three-request lifetime/RSS check:

```sh
python3 FINAL_POC/cancellation_limit_harness.py \
  target/release/verifier-server \
  target/cancellation-test-fixtures/basic-4.pkv \
  target/cancellation-test-fixtures/basic-4-proof.json
python3 FINAL_POC/resource_lifetime_harness.py \
  target/release/verifier-server \
  target/cancellation-test-fixtures/basic-4.pkv \
  target/cancellation-test-fixtures/basic-4-proof.json
```

Both tests set a two-second request timeout and semaphore limit one. The first script delays one loopback PKV response for five seconds. The second delays at most three sequential PKV responses for eight seconds, samples Linux `/proc/<pid>/status` RSS at 50 ms intervals, checks that incomplete responses overlap, and waits for all responses and late R1CS GETs to drain. It does not impose memory thresholds or run a load test.

The same commands are run by `.github/workflows/ssrf-route-loopback.yml` with `suite=cancellation`. Successful run [#9](https://github.com/arsh0198/provekit/actions/runs/51396747307) executed both harnesses. The retained observations and hashes are in `../evidence/actions-run-9-bounded-lifetime-observations.log` and `../evidence/SHA256SUMS`.

## Limits

The route currently returns HTTP 500 before the Go verifier is launched because gnark parameter export is disabled for the current witness commitment. These PoCs establish cancellation and artifact-fetch behavior only; they do not establish successful proof verification, SSRF access to sensitive services, or resource-exhaustion impact.
