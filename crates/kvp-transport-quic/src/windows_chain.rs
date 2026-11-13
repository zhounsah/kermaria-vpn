//! Contrôle CryptoAPI supplémentaire pour les CRL de base et delta Windows.
//! WebPKI reste responsable du pin d'autorité, de l'EKU et de la preuve TLS.
use crate::Error;
use rustls::pki_types::CertificateDer;

pub fn verify(certificate: &CertificateDer<'_>) -> Result<(), Error> {
    use std::{mem::size_of, ptr};
    use windows_sys::Win32::Security::Cryptography::*;
    if certificate.is_empty() || certificate.len() > 65_536 {
        return Err(Error::TlsConfiguration);
    }
    // Handles are used synchronously and released on every branch. No store,
    // trust setting, key or revocation cache is changed by this code.
    unsafe {
        let context = CertCreateCertificateContext(
            X509_ASN_ENCODING,
            certificate.as_ptr(),
            certificate.len() as u32,
        );
        if context.is_null() {
            return Err(Error::TlsConfiguration);
        }
        let parameters = CERT_CHAIN_PARA {
            cbSize: size_of::<CERT_CHAIN_PARA>() as u32,
            dwUrlRetrievalTimeout: 3_000,
            ..Default::default()
        };
        let mut chain = ptr::null_mut();
        let ok = CertGetCertificateChain(
            1usize as HCERTCHAINENGINE,
            context,
            ptr::null(),
            ptr::null_mut(),
            &parameters,
            CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
            ptr::null(),
            &mut chain,
        );
        let valid = ok != 0 && !chain.is_null() && (*chain).TrustStatus.dwErrorStatus == 0;
        if !chain.is_null() {
            CertFreeCertificateChain(chain);
        }
        CertFreeCertificateContext(context);
        if valid {
            Ok(())
        } else {
            Err(Error::TlsConfiguration)
        }
    }
}
