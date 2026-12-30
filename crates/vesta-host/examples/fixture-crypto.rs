//! Keys and signatures for the repository's public laboratory fixtures.
#[path = "fixture-crypto/cert.rs"]
mod cert;

use clap::{Parser, Subcommand};
use pkcs8::{
    der::{asn1::UintRef, Encode, EncodePem},
    LineEnding, SecretDocument,
};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use vesta_host::ec::{Curve, PrivateKey, SignatureEncoding};
use zeroize::Zeroizing;

#[derive(Parser)]
struct Options {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    EcKey {
        parameter: u8,
        path: PathBuf,
        #[arg(long)]
        public_pem: bool,
    },
    RsaKey {
        bits: usize,
        path: PathBuf,
    },
    DapSign {
        key: PathBuf,
    },
    Issue(cert::Issue),
    Crl(cert::Crl),
    Localhost {
        key: PathBuf,
    },
    Sha1Block,
}

type Error = Box<dyn std::error::Error>;

fn read_key(path: &Path) -> Result<PrivateKey, Error> {
    PrivateKey::from_pem(&Zeroizing::new(fs::read(path)?))
}

fn save(path: PathBuf, pem: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(pem)
}

fn rsa_key(bits: usize, path: PathBuf) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !matches!(bits, 1024 | 2048) {
        return Err("unsupported DAP modulus size".into());
    }
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, bits)?;
    let modulus = key.n_bytes();
    let exponent = key.e_bytes();
    let public = [UintRef::new(&modulus)?, UintRef::new(&exponent)?];
    let components = [
        key.d().to_be_bytes(),
        key.primes()[0].to_be_bytes(),
        key.primes()[1].to_be_bytes(),
        key.dp().ok_or("missing RSA exponent1")?.to_be_bytes(),
        key.dq().ok_or("missing RSA exponent2")?.to_be_bytes(),
        key.crt_coefficient()
            .ok_or("missing RSA coefficient")?
            .to_be_bytes(),
    ]
    .map(Zeroizing::new);
    let mut private = vec![UintRef::new(&[0])?, public[0], public[1]];
    for component in &components {
        private.push(UintRef::new(component)?);
    }
    let pem = SecretDocument::encode_msg(&private)?.to_pem("RSA PRIVATE KEY", LineEnding::LF)?;
    save(path, pem.as_bytes())?;
    Ok(public.to_der()?)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = match Options::parse().action {
        Action::EcKey {
            parameter,
            path,
            public_pem,
        } => {
            let curve = Curve::from_parameter(parameter).ok_or("unknown GP curve reference")?;
            let key = PrivateKey::generate(curve).map_err(|_| "EC key generation failed")?;
            save(
                path,
                key.sec1_pem().map_err(|_| "invalid EC key")?.as_bytes(),
            )?;
            if public_pem {
                cert::public_key(&key)?.to_pem(LineEnding::LF)?.into_bytes()
            } else {
                key.public_point()
            }
        }
        Action::RsaKey { bits, path } => rsa_key(bits, path)?,
        Action::DapSign { key } => {
            let key = read_key(&key)?;
            let mut message = Vec::new();
            io::stdin().lock().read_to_end(&mut message)?;
            let digest = match key.curve().width() {
                32 => Sha256::digest(&message).to_vec(),
                48 => Sha384::digest(&message).to_vec(),
                _ => Sha512::digest(&message).to_vec(),
            };
            key.sign_prehash(&digest, SignatureEncoding::Fixed)
                .map_err(|_| "fixture signature failed")?
        }
        Action::Issue(issue) => issue.run()?,
        Action::Crl(crl) => crl.run()?,
        Action::Localhost { key } => cert::localhost(key)?,
        Action::Sha1Block => {
            let mut block = [0; 64];
            io::stdin().lock().read_exact(&mut block)?;
            let mut state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
            sha1::block_api::compress(&mut state, &[block]);
            state.iter().flat_map(|word| word.to_be_bytes()).collect()
        }
    };
    io::stdout().lock().write_all(&bytes)?;
    Ok(())
}
