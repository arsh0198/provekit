# ProveKit verifier-server findings

Scope: fresh independent audit of `tooling/verifier-server` on `investigation/verifier-attack-surface`. The previously completed SSRF and PKV/R1CS cache investigations are excluded. No production or non-loopback targets were used for dynamic testing.

## Candidate: handler cancellation releases the semaphore while spawned artifact work continues

**Verdict: CONFIRMED BEHAVIOR, SECURITY IMPACT UNPROVEN.** A loopback route test demonstrated that the permit is released after handler timeout while the spawned artifact task continues. No availability impact was demonstrated.

- **Source:** `tooling/verifier-server/src/handlers.rs:37-50` holds the permit in the outer handler; `:65-77` creates a cancellation guard and spawns a task; `:79-94` can return on cancellation. Artifact downloads run at `handlers.rs:176-185` / `services/artifact.rs:159-179`, before the token reaches the verification service (`handlers.rs:187-191`). The outer HTTP timeout is configured at `main.rs:86-89`.
- **Prerequisites:** An unauthenticated caller can submit a syntactically valid `POST /verify` whose first artifact endpoint responds with headers then delays its body beyond the configured server request timeout. The server must be reachable; default listener is all interfaces. No valid verifier artifact is needed because the candidate concerns work before verification.
- **Expected source behavior:** The timeout drops the handler future and its semaphore permit. Its cancellation guard signals the token, but the spawned task is detached when the handler exits. `reqwest::get` / body collection does not receive that token, so artifact processing can remain active. A subsequent request can acquire the single permit while the first task is still active.
- **Observed evidence:** Successful test run `#8`, [GitHub Actions run](https://github.com/arsh0198/provekit/actions/runs/51392719249), commit `3d76ebd6a17e7bde2ee4115677231555b529c9ee`, job `cancellation-test` (`158791293048`). A received HTTP 408 at 17:32:26.488 UTC; B's loopback PKV GET began at 17:32:26.499; A's delayed PKV body completed at 17:32:29.498; A then began its R1CS GET at 17:32:29.506. Harness printed `ASSERTIONS=PASS`. Exact requests, hashes, paths, and excerpts are in `evidence/actions-run-8-cancellation-observations.log`. The earlier run #7 failed before test execution because the test-only proof JSON adapter was missing; it is not evidence.
- **Impact assessment:** Successful run #9 demonstrated three incomplete artifact responses at once after three requests each returned 408, despite a semaphore limit of one. All three bodies and late R1CS GETs completed. RSS was sampled 252 times (776 KiB first sample; 20,716 KiB peak/final), but the first sample preceded server initialization and the increase cannot be attributed to pending downloads. The experiment did not demonstrate harmful task accumulation, exhaustion, or outage. DoS/resource-exhaustion impact remains unproven and is explicitly ineligible under the program policy.
- **Confidence:** Source-level and dynamic post-timeout overlap/drain behavior confidence high. Availability impact remains unproven.

## Candidate: unbounded artifact response buffering

**Verdict: CONFIRMED BEHAVIOR, SECURITY IMPACT UNPROVEN.**

- **Source:** `services/artifact.rs:159-179` performs a GET, collects the complete response with `response.bytes()`, then writes it. No explicit per-artifact byte cap is applied. PKV parsing follows at `services/artifact.rs:182-193`.
- **Prerequisites:** Unauthenticated access to `/verify` and an artifact URL serving a large response. The URL destination controls are part of the prior SSRF investigation and are intentionally not retested here.
- **Expected behavior:** A sufficiently large artifact could consume memory/disk until the response completes or infrastructure limits intervene. The body-size middleware only limits the incoming JSON request, not downloaded artifact bytes.
- **Observed evidence:** Source inspection only. No large-body or high-volume test was performed because the user prohibited disruptive/resource-exhaustion testing. Therefore no impact is claimed.
- **Impact assessment:** Plausible resource-control weakness; exploitability and practical impact remain deployment dependent. Not reported as a confirmed vulnerability.
- **Confidence:** High that the code lacks an explicit artifact-size limit; low for any service impact absent a bounded safe test and deployment context.

## Other reviewed candidates

| Candidate | Verdict | Basis |
|---|---|---|
| Request-controlled local filesystem path traversal | NOT EXPLOITABLE in reviewed code | URL-derived cache component is SHA-256; filenames are fixed (`services/artifact.rs:56-74,203-220`). The artifact base directory is operator configuration. |
| Request-controlled command injection | NOT EXPLOITABLE in currently reachable code | No shell is used; executable path is configuration and arguments are separate values (`services/verification.rs:101-143`). More importantly, current `prepare_gnark_parameters` always errors before spawn (`:70-85`). |
| Unauthorized proof verification or false acceptance | NOT EXPLOITABLE in current path | No route authentication exists, but current route fails before the Go verifier launches (`services/verification.rs:70-85`). No proof acceptance was demonstrated. |
| Version disclosure | CONFIRMED behavior, no meaningful impact established | `/health` returns package version and timestamp (`main.rs:93-100`). This is low-sensitivity metadata; no exploit chain was identified. |

## Reproduction instructions

Use the dedicated fork branch `investigation/verifier-attack-surface`. Hosted execution is preferred because this environment cannot bind local sockets. In GitHub Actions, dispatch `.github/workflows/ssrf-route-loopback.yml` on that branch with input `suite=cancellation`. The test job builds the actual verifier server and repository fixture tools, generates the repository `noir-examples/basic-4` proof/PKV, then invokes the two scripts under `FINAL_POC/`. The harnesses bind only `127.0.0.1`, write logs to stdout, and use temporary artifact directories that are removed at exit.

For a local environment with Rust toolchain and socket binding:

```sh
cargo build --release --locked -p verifier-server -p provekit-cli
cargo build --release --locked -p verifier-server --example proof_to_json
```

Then follow the fixture and harness commands in `FINAL_POC/README.md`. The scripts set a two-second HTTP request timeout and semaphore limit one, run a slow first PKV response and fast second request, then a maximum of three sequential slow requests and record RSS. They make no external requests.

## Repository history and known work

Fork issue/PR searches for verifier-server, SSRF, and cancellation did not find a matching report. Upstream history includes `c4def099` (“fix: use cancellationtoken”), which introduced cancellation handling but does not pass the token to artifact downloads, and `d8ddb6b8` (“chore(tooling): disable gnark parameter export under zook”), which explains why the current route fails before external verification. Upstream issue #517 concerns a separate core-verifier soundness topic and is not this candidate.
