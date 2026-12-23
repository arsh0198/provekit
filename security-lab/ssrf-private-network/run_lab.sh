#!/usr/bin/env bash
set -euo pipefail
ROOT="$(git rev-parse --show-toplevel)"
LAB="$ROOT/security-lab/ssrf-private-network"
EVIDENCE="$LAB/evidence"
FIXTURES="$LAB/fixtures"
PROJECT="provekit-private-ssrf-${USER:-local}-$(date -u +%Y%m%d%H%M%S)"
mkdir -p "$EVIDENCE" "$FIXTURES"
rm -f "$EVIDENCE/attacker.log" "$EVIDENCE/mock-service.jsonl" "$EVIDENCE/verifier.log"

cargo run --release --locked --manifest-path "$ROOT/tooling/cli/Cargo.toml" -- prepare "$ROOT/noir-examples/basic-4" --pkp "$FIXTURES/basic-4.pkp" --pkv "$FIXTURES/basic-4.pkv"
cargo run --release --locked --manifest-path "$ROOT/tooling/cli/Cargo.toml" -- prove --prover "$FIXTURES/basic-4.pkp" --input "$ROOT/noir-examples/basic-4/Prover.toml" --out "$FIXTURES/basic-4.np"
cargo run --release --locked --manifest-path "$ROOT/tooling/cli/Cargo.toml" -- verify --verifier "$FIXTURES/basic-4.pkv" --proof "$FIXTURES/basic-4.np"
cargo run --release --locked --manifest-path "$ROOT/tooling/verifier-server/Cargo.toml" --example proof_to_json -- "$FIXTURES/basic-4.np" > "$FIXTURES/basic-4-proof.json"
sha256sum "$FIXTURES/basic-4.pkv" "$FIXTURES/basic-4.np" "$FIXTURES/basic-4-proof.json" | tee "$EVIDENCE/fixture-sha256.txt"

export EVIDENCE_DIR="$EVIDENCE" FIXTURE_DIR="$FIXTURES"
cleanup() {
  docker compose -p "$PROJECT" -f "$LAB/compose.yml" logs --no-color verifier > "$EVIDENCE/verifier.log" 2>&1 || true
  docker compose -p "$PROJECT" -f "$LAB/compose.yml" down --volumes --remove-orphans || true
}
trap cleanup EXIT
docker compose -p "$PROJECT" -f "$LAB/compose.yml" up -d --build verifier mock-private
docker compose -p "$PROJECT" -f "$LAB/compose.yml" run --rm attacker 2>&1 | tee "$EVIDENCE/attacker.log"
cat "$EVIDENCE/mock-service.jsonl" | tee "$EVIDENCE/mock-service-observations.log"
echo "Evidence saved under $EVIDENCE"
