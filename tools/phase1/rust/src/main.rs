use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use rand_core::OsRng;
use std::error::Error;
use std::fs::{self, File};
use std::io::Read;

const MAX_JSON: usize = 1024 * 1024;
const MANIFEST_DOMAIN: &[u8] = b"SX/MANIFEST/v1\0";

fn read(path: &str, limit: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("vector exceeds the input size limit".into());
    }
    Ok(bytes)
}

fn signing_input(path: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let bytes = read(path, MAX_JSON)?;
    Ok([MANIFEST_DOMAIN, &bytes].concat())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["jcs", input, output] => {
            let bytes = read(input, MAX_JSON)?;
            let canonical = serde_json_canonicalizer::pipe(std::str::from_utf8(&bytes)?)?;
            fs::write(output, canonical)?;
        }
        ["sign-vector", input, public, signature] => {
            let key = SigningKey::random(&mut OsRng);
            let signed: Signature = key.sign(&signing_input(input)?);
            fs::write(public, key.verifying_key().to_encoded_point(false).as_bytes())?;
            fs::write(signature, signed.to_bytes())?;
        }
        ["verify-vector", input, public, signature] => {
            let public = read(public, 65)?;
            if public.len() != 65 || public[0] != 4 {
                return Err("expected an uncompressed P-256 public key".into());
            }
            let key = VerifyingKey::from_sec1_bytes(&public)?;
            let signed = Signature::from_slice(&read(signature, 64)?)?;
            key.verify(&signing_input(input)?, &signed)?;
            println!("signature=valid");
        }
        _ => {
            return Err("commands: jcs INPUT OUTPUT | sign-vector INPUT PUBLIC_KEY SIGNATURE | verify-vector INPUT PUBLIC_KEY SIGNATURE".into());
        }
    }
    Ok(())
}
