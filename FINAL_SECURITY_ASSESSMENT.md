# Final security assessment: ProveKit verifier-server

**Repository/branch:** `arsh0198/provekit`, `investigation/verifier-attack-surface`
**Scope:** current `tooling/verifier-server`, its artifact parser, repository deployment examples, prior recorded loopback evidence, and current HackerOne program page. No upstream source was changed. Dynamic tests used only loopback mocks. No production, cloud metadata, internal, or third-party targets were contacted.

## Executive result

No candidate currently meets the bar for a bounty report with demonstrated security impact. The service has several confirmed behaviors with availability implications: unauthenticated caller-controlled artifact fetches, detached artifact tasks that outlive timed-out HTTP handlers, whole-response buffering, and unbounded decompression of downloaded PKV files. No internal data access, data exfiltration, false proof acceptance, or service-wide resource exhaustion has been demonstrated.

The strongest technical candidate is **post-timeout artifact-task accumulation**. Runs #8 and #9 prove that timed-out handlers release the semaphore while artifact work continues. In run #9, a bounded three-request test observed three simultaneous incomplete mock responses; all three later completed and issued their R1CS GETs. The pinned async Reqwest version has no default total request timeout, and there is no cap on detached tasks. The RSS sample went from 776 KiB at the first sample to 20,716 KiB peak/final, but the first sample preceded server initialization and the test cannot attribute this startup increase to pending downloads. It did not demonstrate memory exhaustion or outage. The behavior is availability-only, and current HackerOne policy explicitly excludes DoS/resource-exhaustion reports. The policy also requires a source-code finding to be reproducible against a running production instance.

## Prioritized candidate summary

| Priority | Candidate | Verdict | Demonstrated impact | Bounty outlook |
|---:|---|---|---|---|
| 1 | Timed-out handlers detach artifact downloads and release the semaphore | **CONFIRMED BEHAVIOR, SECURITY IMPACT UNPROVEN** | In run #8, B started while A's artifact body was pending; A later fetched R1CS after returning 408. No service exhaustion demonstrated. | Weak: availability-only; DoS/resource exhaustion is listed as ineligible. |
| 2 | Unbounded artifact download buffering and PKV decompression | **CONFIRMED BEHAVIOR, SECURITY IMPACT UNPROVEN** | Source permits allocation based on complete remote response/decompressed PKV size. No large body or compression-amplification test was run. | Weak: availability-only; no production impact evidence. |
| 3 | Unauthenticated caller-controlled outbound artifact fetching (prior SSRF evidence) | **CONFIRMED BEHAVIOR, SECURITY IMPACT UNPROVEN** | Loopback tests established GETs and redirect following; no internal resource response or sensitive side effect was tested. | Potentially stronger than DoS if a real confidentiality/integrity impact is safely demonstrated; currently insufficient. |
| 4 | PKV-only cache alias | **CONFIRMED BEHAVIOR, SECURITY IMPACT UNPROVEN** | Existing run #5 established stale R1CS reuse; a valid proof did not pass the route because verifier parameter export errors first. No repeated test here. | No security boundary effect established; likely correctness/cache inconsistency only. |
| 5 | Request-controlled filesystem traversal or command injection | **NOT EXPLOITABLE** | Artifact path component is a URL SHA-256 and file names are fixed; request values are not passed through a shell. | No finding. |
| 6 | Unauthorized proof acceptance | **NOT EXPLOITABLE on the current route** | The current route unconditionally errors in `prepare_gnark_parameters` before spawning the Go verifier. | No finding absent a working verification path and proof bypass. |

## Candidate 1: cancellation and semaphore lifetime

**Verdict: CONFIRMED BEHAVIOR, SECURITY IMPACT UNPROVEN.**

### Root cause and locations

- `tooling/verifier-server/src/handlers.rs:37-50`: `OwnedSemaphorePermit` is scoped to the HTTP handler.
- `handlers.rs:65-77`: the handler creates a `CancellationToken` drop guard and spawns a Tokio task. The `JoinHandle` is not aborted when the handler ends.
- `handlers.rs:79-94`: the handler selects between task completion and cancellation. A timeout/drop of the handler causes the guard to cancel the token; the select branch returns and drops the handle, which detaches rather than aborts the spawned task.
- `handlers.rs:176-185`: artifact preparation runs before cancellation is passed to verification.
- `services/artifact.rs:159-179`: Reqwest fetch and body buffering receive no cancellation token.
- `main.rs:86-89`, `config.rs:61-83`: the Tower request timeout and semaphore limit are environment-configurable; defaults are 1,200 seconds and one permit.

### Reachability and observed behavior

`POST /verify` has no authentication. A valid proof JSON and PKV URL are enough to reach artifact fetching; the R1CS file does not need to be valid for this behavior. Run #8 [completed successfully](https://github.com/arsh0198/provekit/actions/runs/51392719249) on commit `3d76ebd6a17e7bde2ee4115677231555b529c9ee` using a loopback-only mock. Request A received 408 at `17:32:26.488 UTC`; B's fast PKV GET started at `17:32:26.499 UTC`; A's slow PKV body completed at `17:32:29.498 UTC`; and A then started its R1CS GET at `17:32:29.506 UTC`. The harness assertion passed. The relevant evidence excerpt and hashes are in `evidence/`.

### Limits and impact

The server semaphore limits active handler futures, not detached artifact tasks. The reqwest dependency is locked to 0.12.28 (`Cargo.lock:5154-5156`); the async builder documentation states that its total request timeout defaults to “no timeout,” while the timeout applies to the entire response body when configured ([Reqwest 0.12.28 documentation](https://docs.rs/reqwest/0.12.28/reqwest/struct.ClientBuilder.html#method.timeout)). The route timeout therefore does not bound artifact-task lifetime. No global detached-task cap is present.

This allows multiple in-flight artifact requests after successive HTTP timeouts, in principle with a caller-controlled or caller-operated server that holds response bodies open. Run #8 demonstrated two overlapping requests. Successful run #9 demonstrated three timed-out requests with three incomplete PKV responses concurrently outstanding (timestamps 17:51:35.932, 17:51:37.935, and 17:51:39.939 UTC), then all three bodies and late R1CS GETs completed by 17:51:47.948. This confirms bounded accumulation and drain behavior. It did not demonstrate a harmful task count, memory growth attributable to pending downloads, file-descriptor exhaustion, or service outage. The RSS sampler took 252 samples; reported initial was 776 KiB and peak/final 20,716 KiB, which includes process startup and is not attributed to the test requests. This is not a stress test and cannot establish outage impact.

The docs' example container configuration uses a 60-second request timeout and semaphore limit two (`docs/src/content/docs/reference/starter-template.mdx:90-107`), but this is an example, not evidence of a production deployment. The ordinary compose file exposes port 3000 and has no application auth or egress policy (`tooling/verifier-server/docker-compose.yml`). The repository does not identify a live deployed verifier-server or an outbound network policy. No such policy can be inferred from the source.

### Reproduction

Run the workflow on `investigation/verifier-attack-surface`, input `suite=cancellation`. It builds the actual server plus a repository-generated `noir-examples/basic-4` PKV/proof, then runs:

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

The second harness runs no more than three sequential two-second requests against an eight-second loopback PKV response, records RSS, verifies overlap, and waits for all mock bodies and late R1CS GETs to finish. All artifact cache data is inside a temporary directory and removed at exit. Successful run [#9](https://github.com/arsh0198/provekit/actions/runs/51396747307) completed both harnesses; the job uploaded artifact `verifier-server-cancellation-and-lifetime-test-logs` (artifact ID `17691595901`). Relevant timestamps, URLs, hashes, observed RSS, cache paths, and assertions are preserved in `evidence/actions-run-9-bounded-lifetime-observations.log`; the archive digest is in `evidence/README.md`.

### Duplicate assessment

No matching public upstream issue or PR was found in focused searches for verifier-server cancellation/SSRF. Upstream commit `c4def099` introduced cancellation-token handling but did not pass the token into artifact download. This is relevant history, not a public vulnerability report. The prior investigation already established this behavior in run #8. Private HackerOne reports cannot be ruled out.

## Candidate 2: unbounded response buffering and PKV decompression

**Verdict: CONFIRMED BEHAVIOR, SECURITY IMPACT UNPROVEN.**

### Root cause and locations

- `tooling/verifier-server/src/services/artifact.rs:159-179`: fetches an artifact and calls `response.bytes()` before writing it. There is no explicit body-size cap or streaming-to-file limit. `Content-Length` is not used as a bound.
- `artifact.rs:182-193`: the downloaded `.pkv` is parsed before the route attempts verification.
- `provekit/common/src/file/io/mod.rs:67-87`: PKV extension selects the binary parser.
- `provekit/common/src/file/io/bin.rs:113-146,238-273`: the parser decompresses zstd/XZ input with `read_to_end` into a growing `Vec` before postcard decoding. No maximum decompressed length or expansion ratio is imposed.
- `main.rs:88-89`: the 10 MiB body limit applies to the inbound JSON request, not the remote artifact body.

### Prerequisites, behavior, and impact

An unauthenticated caller can submit a URL for a PKV file served by a reachable endpoint. A large HTTP response can be fully held in memory by Reqwest `bytes()`; a small compressed artifact can cause a much larger decompressed allocation in the PKV parser. The current route reaches PKV parsing before the disabled gnark exporter error.

This is an unbounded allocation path in source, but the assessment did not send a large artifact or decompression bomb and does not claim practical memory exhaustion, process crash, or cross-tenant impact. No dynamic parser PoC was run because a scaling test would move toward the explicitly prohibited resource-exhaustion behavior. A harmless bounded-size acceptance experiment could establish the absence of an application limit, but would not prove availability impact.

### Duplicate assessment

Focused public searches found no matching issue or PR. The same external artifact-download surface is part of the prior SSRF work; this is a separate body-size/parser resource concern. Private reports and duplicates remain unknown.

## Candidate 3: SSRF and redirect destination control

**Verdict: CONFIRMED BEHAVIOR, SECURITY IMPACT UNPROVEN.**

This candidate is recorded here without re-running the completed SSRF harness. `VerifyRequest::validate_url` only requires the string to start with `http://` or `https://` (`models.rs:171-177`). `download_file` calls `reqwest::get(url)` (`artifact.rs:159-166`), and Reqwest 0.12.28 defaults to following up to 10 redirects ([Reqwest redirect documentation](https://docs.rs/reqwest/0.12.28/reqwest/redirect/struct.Policy.html)). The source has no hostname/IP allowlist, IPv4/IPv6 range check, DNS result pinning/revalidation, or port policy. User-info syntax is not explicitly rejected. Redirect destinations are not revalidated by application code. Caller-controlled DNS and redirect targets therefore control where the server makes requests, subject to the server's actual network path. The HTTP(S) prefix check is not a complete URL parser; syntactic parsing is deferred to Reqwest.

Existing tests established unauthenticated artifact GETs and redirect-following between loopback mocks. Malformed URL inputs failed before a mock GET. IPv4/IPv6 special-use addresses, DNS rebinding, user-info URL forms, non-default ports, and redirect scheme changes were not dynamically tested. No cloud metadata, internal network, production service, or third-party destination was contacted. The response does not disclose fetched bytes; it returns generic internal errors or download status errors. No confidentiality, integrity, or meaningful internal side effect has been shown. The deployment's outbound ACLs are unknown: the repo's container example/compose does not establish what a real deployment can reach.

Focused upstream issue/PR searches found no matching public report. Repository docs warn users to restrict artifact URL sources in production (`docs/src/content/docs/reference/starter-template.mdx:69`), so novelty and deployment applicability require triage. The current source asset shows no resolved HackerOne reports for this repo at the time checked, but that does not eliminate private duplicates.

## Candidate 4: cache alias and tenant separation

**Verdict: CONFIRMED BEHAVIOR, SECURITY IMPACT UNPROVEN.**

No basic cache test was repeated. Existing successful run #5 showed the cache directory is derived from the PKV URL, so the same PKV URL with a different R1CS URL can reuse the earlier R1CS artifact. `ArtifactService` is process-global state and has no tenant key (`state.rs`, `services/artifact.rs:31-74`); same-URL requests share a cache directory. However, the current route unconditionally errors in `VerificationService::prepare_gnark_parameters` (`services/verification.rs:70-85`) before the Go verifier launches. No false proof acceptance, invalid-proof acceptance, or tenant authorization boundary was demonstrated. The evidence remains a correctness/cache inconsistency only.

## Candidate 5: path traversal, command arguments, and proof acceptance

**Verdict: NOT EXPLOITABLE in the reviewed current path.**

The filesystem path uses a SHA-256 URL digest plus fixed filenames (`artifact.rs:56-74,203-220`); request strings are not joined directly as path segments. The verifier executable path is trusted environment configuration, and fixed file paths are passed as distinct `Command::arg` values (`verification.rs:101-143`); there is no shell interpolation. More importantly, the unconditional error at `verification.rs:70-85` prevents the subprocess path from being reached. No valid or invalid proof is accepted by the current server route, so no verification bypass is claimed.

## Other controls and information exposure

- `GET /health` requires no auth and returns health, package version, and time (`main.rs:93-100`). This is low-sensitivity metadata.
- `POST /verify` has no application authentication/authorization or tenant identity. JSON decoding occurs before semaphore acquisition (`handlers.rs:18-21`). The JSON body has a 10 MiB cap; there is no rate limit, per-client quota, or ingress connection limit in the application router.
- The semaphore defaults to one but is not a strict cap on background tasks after handler cancellation.
- `VERIFIER_TIMEOUT_SECONDS` applies only to the subprocess stage, which is currently unreachable. Optional `maxVerificationTime` is checked after subprocess completion (`verification.rs:321-329`), and does not bound artifact download/PKV parse.
- Internal errors are generic on the wire (`error.rs:44-79`), while URLs and some operational detail are logged server-side (`handlers.rs:22-31`, artifact service instrumentation). Download failures include the upstream HTTP status, but no remote response body is reflected.
- No route-controlled absolute filesystem path or subprocess command value was identified.

## HackerOne eligibility and duplicate review

The live [Tools for Humanity HackerOne scope/policy](https://hackerone.com/toolsforhumanity/policy_scopes) lists `https://github.com/worldfnd/provekit` as an in-scope, bounty-eligible source-code asset (last updated December 15, 2026; zero resolved reports displayed for that asset at review time). The same policy says DoS is not allowed/ineligible and says open-source findings based on source review need a working PoC reproducible against the running production instance. The program also excludes researchers who authored the affected code or were involved in its integration/creation; investigation-only fork commits here do not by themselves establish such involvement in the affected upstream application code. That eligibility condition should be checked by the reporter against their own history.

The policy forbids tests that compromise real users/live service without prior written permission. This investigation did not contact production. As a result:

- The cancellation and unbounded-memory candidates are availability-only and do not fit the program's stated DoS eligibility.
- The SSRF behavior could be relevant to confidentiality/integrity only if an authorized, in-scope production instance showed a meaningful impact. The local loopback evidence cannot establish that.
- The cache issue has no demonstrated security-boundary effect.
- There is no basis to submit a report claiming a vulnerability today. **No `HACKERONE_REPORT_DRAFT.md` was created.**

No matching public issue or pull request was found in focused searches of `worldfnd/provekit` for verifier-server SSRF/cancellation. Public HackerOne scope displayed zero resolved reports on this asset. Neither check proves that no private/undisclosed duplicate exists.

## Strongest bounty candidate and remaining evidence

**Strongest technical candidate:** unauthenticated SSRF through PKV/R1CS artifact URLs, because it is caller reachable and could cross confidentiality/integrity boundaries if a real deployed instance has access to sensitive services. Current evidence demonstrates outbound requests only. It is **not** a reportable confirmed vulnerability based on the evidence collected here.

To move it toward a valid report, the missing evidence is:

1. An in-scope, running production instance that actually exposes this verifier-server route, or a program-provided production-equivalent test instance.
2. Written program authorization for any live test that could reach a sensitive service; no internal/metadata probing should occur without that authorization and an approved target.
3. A safe, reproducible demonstration that a destination accessible only to the server yields a meaningful confidentiality or integrity effect (or a program-approved proxy/sandbox proving the same), not merely an outbound GET or HTTP status.
4. Confirmation that the result is not a private/known duplicate and that the reporter meets the policy's participation eligibility.

Until those conditions are met, do not submit a report asserting internal access or exfiltration. The run #9 bounded cancellation test can refine the availability mechanics, but it will not overcome the policy's DoS exclusion.
