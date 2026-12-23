# ProveKit verifier-server SSRF investigation

## Scope and evidence status

This investigation is limited to the local `worldfnd/provekit` source and a manually triggered GitHub Actions test that targets loopback mock servers only. No production endpoint, external host, cloud metadata address, or real internal network is contacted. The workflow and harness are committed on local branch `codex/ssrf-route-loopback-harness`; nothing is pushed upstream.

No route-level execution has been performed yet. The hosted-runner workflow cannot be dispatched from this environment because GitHub CLI is not authenticated. Results must be filled from the workflow artifact before any runtime conclusion is made.

## Source analysis

`tooling/verifier-server/src/main.rs` registers unauthenticated `POST /verify` with no auth middleware in the route stack. `VerifyRequest` in `src/models.rs` requires JSON fields `pkvUrl` (string), `r1csUrl` (string), and `np` (non-null JSON). `pkUrl`, `vkUrl`, `verificationParams`, and `metadata` are optional.

Validation only checks that each supplied artifact URL begins with `http://` or `https://`; it does not parse URLs or restrict host/IP ranges. It does not require `pkUrl` or `vkUrl`. The `np` field is deserialized before artifact handling as `ProvekitProof<Bn254Field>`. The minimal serde-shaped test value is:

```json
{"public_inputs":[],"whir_r1cs_proof":{"narg_string":"","hints":""}}
```

The byte fields use hex strings in human-readable JSON. Empty strings suffice for structural deserialization; cryptographic validity is irrelevant to reaching the fetch, because artifact preparation runs before proof verification.

`verify_handler` calls `decode_noir_proof()` and then `ArtifactService::prepare_artifacts`. The service creates a cache directory from SHA-256 of `pkvUrl`, downloads missing required artifacts in order (`pkvUrl`, then `r1csUrl`) using `reqwest::get`, then loads the PKV file. Optional `pkUrl` and `vkUrl` are downloaded only when supplied. A fresh isolated artifact directory is used by the harness so each unique PKV URL causes a fresh PKV download.

The service’s reqwest client follows its library defaults, including normal redirect handling. The test uses only literal `127.0.0.1` URLs, and the redirect destination is another loopback mock.

## Test cases

The manual workflow builds the actual `verifier-server` binary and starts two local mock servers plus the server, all bound to `127.0.0.1`. The mock artifacts intentionally contain invalid bytes. This is sufficient to establish whether the route sends HTTP GETs; it does not produce a valid cryptographic artifact or complete verification.

1. HTTP URL to `/valid.pkv` plus `/valid-r1cs.json` on mock 1.
2. HTTP URL to `/invalid.pkv` plus `/invalid-r1cs.json` on mock 1.
3. `/redirect` on mock 1 returns a 302 to `/redirect-target` on mock 2, with R1CS on mock 1.
4. Malformed `pkvUrl` `http://[::1` plus R1CS on mock 1.
5. `/direct.pkv` on mock 2 plus R1CS on mock 1.

The workflow prints exact UTC timestamps, each `/verify` HTTP status and response body, per-case GET logs from each mock, and the verifier-server logs. It uploads `ssrf-route-test.log` as an artifact. Assertions require route-triggered GETs, redirect following, direct second-mock access, and no mock GET for the malformed URL.

## Runtime results

**Not run.** No test logs are available yet. Trigger the workflow on this branch in a repository where the branch exists; download the `ssrf-route-test-log` artifact. The local checkout has no GitHub credentials and no push will be made to `worldfnd/provekit`.

## Security assessment

- Unauthenticated trigger: Source inspection shows no authentication layer on `POST /verify`; actual HTTP behavior remains to be confirmed by workflow execution.
- Arbitrary destinations: Source validation permits any string with an HTTP(S) prefix and `reqwest::get` performs resolution/connection without application-level destination checks. Loopback-only testing can establish request control and redirects but cannot establish access to arbitrary external/internal destinations. Do not test those destinations in this harness.
- Redirects: The harness can establish whether the configured reqwest behavior follows a redirect from one local mock to another. Cross-boundary security impact is not tested.
- Response observability: The handler returns generic verification/error responses. The artifact service does not copy fetched response bodies into the caller response. Actual error serialization must be confirmed from the logged route responses.
- Impact: No SSRF finding is confirmed until the hosted route test logs demonstrate unauthenticated fetches. The harness intentionally makes no claims about reaching non-loopback destinations or data exfiltration.

## Trigger command

After making this branch available in a non-upstream test repository, use GitHub Actions → **verifier-server loopback SSRF route test** → **Run workflow**, select this branch, then download the `ssrf-route-test-log` artifact. CLI equivalent:

```sh
gh workflow run ssrf-route-loopback.yml --repo OWNER/REPO --ref codex/ssrf-route-loopback-harness
```

The workflow has read-only `contents: read` permission and only uses GitHub-hosted Ubuntu plus loopback traffic for the test.
