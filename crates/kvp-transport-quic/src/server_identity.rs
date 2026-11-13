//! Identité TLS commune : clé logicielle explicite ou signature CNG sans export.
use crate::Error;
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    sign::CertifiedKey,
};
use std::sync::Arc;

pub fn from_pkcs8(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>, Error> {
    let key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|_| Error::TlsConfiguration)?;
    let certified = CertifiedKey::new(chain, key);
    certified
        .keys_match()
        .map_err(|_| Error::TlsConfiguration)?;
    Ok(Arc::new(certified))
}

/// Seul LocalMachine/My est consulté. Le DER public attendu est également pincé :
/// ni recherche par sujet, ni repli vers un fichier de clé, ni import PKCS#12.
#[cfg(windows)]
pub fn from_cng(
    chain: Vec<CertificateDer<'static>>,
    sha256_hex: &str,
) -> Result<Arc<CertifiedKey>, Error> {
    use rustls_cng::{
        signer::CngSigningKey,
        store::{CertStore, CertStoreType},
    };
    let pin = parse_sha256(sha256_hex)?;
    let store =
        CertStore::open(CertStoreType::LocalMachine, "MY").map_err(|_| Error::TlsConfiguration)?;
    let contexts = store
        .find_by_sha256(pin)
        .map_err(|_| Error::TlsConfiguration)?;
    if contexts.len() != 1 || chain.first().map(|c| c.as_ref()) != Some(contexts[0].as_der()) {
        return Err(Error::TlsConfiguration);
    }
    // Acquire silently through CryptAcquireCertificatePrivateKey; signing stays
    // in the existing KSP and is subject to its machine-key ACL.
    let key = CngSigningKey::new(
        contexts[0]
            .acquire_key(true)
            .map_err(|_| Error::TlsConfiguration)?,
    )
    .map_err(|_| Error::TlsConfiguration)?;
    Ok(Arc::new(CertifiedKey::new(chain, Arc::new(key))))
}

pub fn parse_sha256(value: &str) -> Result<[u8; 32], Error> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::TlsConfiguration);
    }
    let mut pin = [0; 32];
    for (byte, pair) in pin
        .iter_mut()
        .zip(value.as_bytes().as_chunks::<2>().0.iter())
    {
        *byte = u8::from_str_radix(
            std::str::from_utf8(pair).map_err(|_| Error::TlsConfiguration)?,
            16,
        )
        .map_err(|_| Error::TlsConfiguration)?;
    }
    Ok(pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pin_requires_exact_sha256_without_store_or_subject_fallback() {
        assert_eq!(parse_sha256(&"aB".repeat(32)).unwrap(), [0xab; 32]);
        for value in [
            "",
            "CN=localhost",
            &"0".repeat(63),
            &"g".repeat(64),
            &"é".repeat(32),
        ] {
            assert!(parse_sha256(value).is_err());
        }
    }
}
