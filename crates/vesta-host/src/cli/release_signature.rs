use crate::{
    crypto::{
        ec::{Curve, PrivateKey, SignatureEncoding},
        sha256,
    },
    Error,
};
use clap::Subcommand;
use p256::{
    ecdsa::{signature::Verifier, Signature, VerifyingKey},
    pkcs8::{DecodePublicKey, EncodePublicKey, LineEnding},
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    path::PathBuf,
};
use zeroize::Zeroizing;

#[derive(Subcommand)]
pub(super) enum Action {
    /// Validate the EUM's P-256 public key and write its canonical SPKI PEM.
    PublicKey { key: PathBuf },
    /// Sign the manifest from standard input and write a detached DER signature.
    Sign { key: PathBuf },
    /// Verify the manifest from standard input and print the image's SHA-256 digest.
    Verify {
        key: PathBuf,
        signature: PathBuf,
        image: PathBuf,
    },
}

impl Action {
    pub(super) fn run(self) -> Result<(), Error> {
        match self {
            Self::PublicKey { key } => {
                let public = p256::PublicKey::from_public_key_pem(&fs::read_to_string(key)?)?;
                print!("{}", public.to_public_key_pem(LineEnding::LF)?);
            }
            Self::Sign { key } => {
                let private = PrivateKey::from_pem(&Zeroizing::new(fs::read(key)?))?;
                if private.curve() != Curve::P256 {
                    return Err("expected a P-256 release key".into());
                }
                let message = io::read_to_string(io::stdin().lock())?;
                let signed = private
                    .sign_prehash(&sha256(message.as_bytes()), SignatureEncoding::Der)
                    .map_err(|_| "release signing failed")?;
                io::stdout().lock().write_all(&signed)?;
            }
            Self::Verify {
                key,
                signature,
                image,
            } => {
                let public = VerifyingKey::from_public_key_pem(&fs::read_to_string(key)?)?;
                let signature = Signature::from_der(&fs::read(signature)?)?;
                let message = io::read_to_string(io::stdin().lock())?;
                public
                    .verify(message.as_bytes(), &signature)
                    .map_err(|_| "invalid release signature")?;
                let mut image = fs::File::open(image)?;
                let mut hash = Sha256::new();
                let mut buffer = [0; 16 * 1024];
                loop {
                    let count = image.read(&mut buffer)?;
                    if count == 0 {
                        break;
                    }
                    hash.update(&buffer[..count]);
                }
                let mut output = io::stdout().lock();
                for byte in hash.finalize() {
                    write!(output, "{byte:02x}")?;
                }
                writeln!(output)?;
            }
        }
        Ok(())
    }
}
