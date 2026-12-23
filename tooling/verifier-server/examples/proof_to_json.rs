//! Convert a repository-generated ProveKit `.np` file to the JSON representation
//! expected by verifier-server's `/verify` request.

use {
    provekit_backend_bn254::{Bn254Field, ProvekitProof},
    provekit_common::file,
    std::{env, path::Path},
};

fn main() -> anyhow::Result<()> {
    let path = env::args().nth(1).ok_or_else(|| {
        anyhow::anyhow!("usage: proof_to_json <proof.np>")
    })?;
    let proof: ProvekitProof<Bn254Field> = file::read(Path::new(&path))?;
    println!("{}", serde_json::to_string(&proof)?);
    Ok(())
}
