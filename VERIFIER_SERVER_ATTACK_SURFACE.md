# ProveKit verifier-server attack surface

Scope: `tooling/verifier-server` at the investigation branch head. This is a source audit of the currently checked out fork, plus a deterministic loopback test of the request cancellation path. Prior SSRF and PKV/R1CS cache findings are deliberately not re-tested or reclassified here.

## Externally reachable HTTP routes

| Route | Inputs | Authentication | Security-sensitive behavior |
|---|---|---|---|
| `GET /health` | None | None | Returns status, compiled package version, and current timestamp. |
| `POST /verify` | JSON `VerifyRequest` (below) | None | Decodes a proof, downloads/caches artifacts, loads PKV, then attempts proof verification. |
| CORS preflight (`OPTIONS`) | Origin/method/headers | None | Middleware allows any origin, method, and header; it does not implement application authorization. |
| Other paths/methods | Framework routing inputs | None | Axum default 404/405 behavior; no application handler. |

The listener binds to `0.0.0.0:3000` by default (`main.rs:44-54`, `config.rs:61-95`). Deployments can override host and port. No route implements authentication, authorization, tenant identity, or per-client quotas. `/verify` defaults to a 10 MiB HTTP request-body limit, a 1,200-second middleware timeout, and a semaphore limit of one (`config.rs:61-95`; `main.rs:70-90`). These are process-wide controls, not tenant isolation.

`POST /verify` requires `pkvUrl`, `r1csUrl`, and `np`; `pkUrl`, `vkUrl`, `verificationParams`, and `metadata` are optional (`models.rs:8-30`). Validation checks that URLs are nonempty and begin with `http://` or `https://`, that `np` is not JSON null, and that an optional `maxVerificationTime` is 1–300 seconds (`models.rs:119-177`). It does not deeply validate the proof before deserialization.

## Request call chain

1. Axum routes the JSON request through tracing, permissive CORS, request timeout, and body-size middleware (`main.rs:70-90`). JSON decoding occurs in the handler extractor before application-level semaphore acquisition (`handlers.rs:18-21`).
2. The handler logs request metadata and the supplied URLs, then acquires the shared semaphore (`handlers.rs:22-50`). It validates the request and spawns a detached Tokio task for `verification(...)` (`handlers.rs:52-77`). A cancellation token drop guard is owned by the handler; the handler selects between task completion and token cancellation (`handlers.rs:65-94`).
3. The task deserializes `np` into `ProvekitProof<Bn254Field>` (`handlers.rs:169-174`). It then calls `ArtifactService::prepare_artifacts` without passing a cancellation token (`handlers.rs:176-185`).
4. Artifact preparation derives its cache directory from the PKV URL, downloads missing files, and loads PKV through `provekit_common::file::read` (`services/artifact.rs:31-53`). Downloads use `reqwest::get`, buffer the full response with `response.bytes()`, and write it to disk (`services/artifact.rs:159-179`). Request-controlled URLs select network destinations, as noted in the prior SSRF work; this audit does not repeat those tests. The directory base is configured by `VERIFIER_ARTIFACTS_DIR` and defaults to `./artifacts` (`config.rs:121-137`).
5. Only after artifact downloads and PKV loading does the task call the verification service with the cancellation token (`handlers.rs:187-191`). The currently checked-in `prepare_gnark_parameters` always returns an internal error (`services/verification.rs:70-85`), so the configured verifier subprocess is not reached on the present path. If restored, the command is created with a configured binary path and server-generated artifact paths; request strings are not shell-interpolated (`services/verification.rs:87-143`).
6. The error mapper returns generic HTTP 500 text for internal failures, 502 for download failures, and structured responses for other outcomes (`error.rs:44-79`; `handlers.rs:112-158`). Internal detail is logged server-side. The current disabled exporter means a successful proof acceptance/rejection is not available through this code path.

## Trust boundaries and controls

- **Request body:** JSON is capped at 10 MiB, but nested proof values can still consume deserialization CPU/memory within that cap.
- **Remote artifacts:** There is no explicit artifact byte limit in `download_file`; a response is fully buffered before write. The request timeout is not a dedicated download timeout. The PKV parser is another input parser. The current flow reaches this work before the verifier stage that accepts a cancellation token.
- **Concurrency:** A shared semaphore defaults to one, but it is held by the handler, not the spawned work task. The handler’s cancellation can release the permit while that task continues. See the tested candidate in `VERIFIER_SERVER_FINDINGS.md`.
- **Filesystem:** The cache base is operator configured; URL-derived component is a SHA-256 digest and artifact names are fixed in `ArtifactPaths`. No request URL is directly used as a path component. There is no tenant-specific artifact directory or authorization boundary.
- **Subprocess:** Configurable executable path is trusted deployment configuration. Arguments are passed as distinct `Command::arg` values. Current unconditional exporter error blocks this code from being reached.
- **Information disclosure:** `/health` exposes version and time. `/verify` logs request URLs and request ID; internal errors are generic on the wire. No artifact bytes are returned in the response.

## Reproduction

The cancellation boundary PoC is `tooling/verifier-server/tests/cancellation_limit_harness.py`. It uses a repository-generated proof and PKV plus a single `127.0.0.1` mock server. The GitHub Actions workflow is `.github/workflows/ssrf-route-loopback.yml`, dispatchable with `suite=cancellation`. It builds the actual server and repository fixture tools, then runs the harness. No production, third-party, cloud metadata, or internal network target is used.

Run #8 confirmed post-timeout artifact work and semaphore overlap. The bounded three-request follow-up is in `tooling/verifier-server/tests/resource_lifetime_harness.py` and run #9; see `FINAL_SECURITY_ASSESSMENT.md` for the impact and policy assessment.
