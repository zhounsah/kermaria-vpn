//! Contrôle CryptoAPI supplémentaire pour les CRL de base et delta Windows.
//! WebPKI reste responsable du pin d'autorité, de l'EKU et de la preuve TLS.
use crate::Error;
use rustls::pki_types::CertificateDer;

/// Check the Windows system clock against both CRL update bounds. CryptoAPI
/// parses the standard CRL; signature and issuer remain the TLS verifier's job.
pub fn crl_time_valid(der: &[u8]) -> bool {
    use windows_sys::Win32::Security::Cryptography::{CertCreateCRLContext, CertFreeCRLContext, CertVerifyCRLTimeValidity, X509_ASN_ENCODING};
    if der.is_empty() || der.len() > 16 * 1024 * 1024 { return false; }
    unsafe {
        let context = CertCreateCRLContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32);
        if context.is_null() { return false; }
        let info = (*context).pCrlInfo;
        let valid = !info.is_null() && CertVerifyCRLTimeValidity(std::ptr::null(), info) == 0;
        CertFreeCRLContext(context);
        valid
    }
}

/// Verify the CRL issuer name and signature using the explicitly selected CA.
/// WebPKI still performs its complete client-chain and revocation checks.
pub fn crl_signed_by(ca: &[u8], der: &[u8]) -> bool {
    use windows_sys::Win32::Security::Cryptography::*;
    if ca.is_empty() || ca.len() > 65536 || der.is_empty() || der.len() > 16 * 1024 * 1024 { return false; }
    unsafe {
        let issuer = CertCreateCertificateContext(X509_ASN_ENCODING, ca.as_ptr(), ca.len() as u32);
        let crl = CertCreateCRLContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32);
        let valid = if issuer.is_null() || crl.is_null() || (*issuer).pCertInfo.is_null() || (*crl).pCrlInfo.is_null() {
            false
        } else {
            let issuer_info = (*issuer).pCertInfo;
            let crl_info = (*crl).pCrlInfo;
            CertCompareCertificateName(X509_ASN_ENCODING, &(*issuer_info).Subject, &(*crl_info).Issuer) != 0
                && CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CRL,
                    crl.cast(), CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT, issuer.cast(), 0, std::ptr::null_mut()) != 0
        };
        if !crl.is_null() { CertFreeCRLContext(crl); }
        if !issuer.is_null() { CertFreeCertificateContext(issuer); }
        valid
    }
}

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

/// CryptoAPI CRL evidence. TLS remains responsible for peer proof and EKU.
#[derive(Debug, Clone, Copy)]
pub struct CrlProbe {
    pub trust_error: u32,
    pub api_error: u32,
    pub delta_required: bool,
    pub base_sha256: Option<[u8; 32]>,
    pub delta_sha256: Option<[u8; 32]>,
    pub accepted: bool,
}

pub fn probe_exclusive_crls(
    leaf: &[u8],
    root: &[u8],
    base: &[u8],
    delta: Option<&[u8]>,
) -> CrlProbe {
    use std::{mem::size_of, ptr, slice};
    use windows_sys::Win32::{Foundation::GetLastError, Security::Cryptography::*};

    struct Handles {
        store: HCERTSTORE,
        leaf: *const CERT_CONTEXT,
        engine: HCERTCHAINENGINE,
        chain: *mut CERT_CHAIN_CONTEXT,
    }
    impl Drop for Handles {
        fn drop(&mut self) {
            unsafe {
                if !self.chain.is_null() {
                    CertFreeCertificateChain(self.chain);
                }
                if !self.engine.is_null() {
                    CertFreeCertificateChainEngine(self.engine);
                }
                if !self.leaf.is_null() {
                    CertFreeCertificateContext(self.leaf);
                }
                if !self.store.is_null() {
                    CertCloseStore(self.store, 0);
                }
            }
        }
    }
    unsafe fn hash(data: &[u8]) -> Option<[u8; 32]> {
        let mut out = [0; 32];
        let mut size = 32;
        if CryptHashCertificate2(
            windows_sys::core::w!("SHA256"),
            0,
            ptr::null(),
            data.as_ptr(),
            data.len() as u32,
            out.as_mut_ptr(),
            &mut size,
        ) == 0
            || size != 32
        {
            None
        } else {
            Some(out)
        }
    }
    unsafe {
        let mut result = CrlProbe {
            trust_error: 0,
            api_error: 0,
            delta_required: false,
            base_sha256: None,
            delta_sha256: None,
            accepted: false,
        };
        let mut h = Handles {
            store: ptr::null_mut(),
            leaf: ptr::null(),
            engine: ptr::null_mut(),
            chain: ptr::null_mut(),
        };
        let mut run = || -> Option<CrlProbe> {
            if [leaf, root, base]
                .iter()
                .any(|x| x.is_empty() || x.len() > 1_048_576)
                || delta.is_some_and(|x| x.is_empty() || x.len() > 1_048_576)
            {
                return None;
            }
            h.store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, ptr::null());
            if h.store.is_null() {
                return None;
            }
            if CertAddEncodedCertificateToStore(
                h.store,
                X509_ASN_ENCODING,
                root.as_ptr(),
                root.len() as u32,
                CERT_STORE_ADD_ALWAYS,
                ptr::null_mut(),
            ) == 0
            {
                return None;
            }
            if CertAddEncodedCRLToStore(
                h.store,
                X509_ASN_ENCODING,
                base.as_ptr(),
                base.len() as u32,
                CERT_STORE_ADD_ALWAYS,
                ptr::null_mut(),
            ) == 0
            {
                return None;
            }
            if let Some(d) = delta {
                if CertAddEncodedCRLToStore(
                    h.store,
                    X509_ASN_ENCODING,
                    d.as_ptr(),
                    d.len() as u32,
                    CERT_STORE_ADD_ALWAYS,
                    ptr::null_mut(),
                ) == 0
                {
                    return None;
                }
            }
            h.leaf =
                CertCreateCertificateContext(X509_ASN_ENCODING, leaf.as_ptr(), leaf.len() as u32);
            if h.leaf.is_null() {
                return None;
            }
            let root_ctx =
                CertCreateCertificateContext(X509_ASN_ENCODING, root.as_ptr(), root.len() as u32);
            let base_ctx =
                CertCreateCRLContext(X509_ASN_ENCODING, base.as_ptr(), base.len() as u32);
            if root_ctx.is_null() || base_ctx.is_null() {
                if !root_ctx.is_null() {
                    CertFreeCertificateContext(root_ctx);
                }
                if !base_ctx.is_null() {
                    CertFreeCRLContext(base_ctx);
                }
                return None;
            }
            let oid = b"2.5.29.46\0";
            let li = (*h.leaf).pCertInfo;
            let ri = (*root_ctx).pCertInfo;
            let bi = (*base_ctx).pCrlInfo;
            result.delta_required = (!li.is_null()
                && !CertFindExtension(oid.as_ptr(), (*li).cExtension, (*li).rgExtension).is_null())
                || (!ri.is_null()
                    && !CertFindExtension(oid.as_ptr(), (*ri).cExtension, (*ri).rgExtension)
                        .is_null())
                || (!bi.is_null()
                    && !CertFindExtension(oid.as_ptr(), (*bi).cExtension, (*bi).rgExtension)
                        .is_null());
            CertFreeCertificateContext(root_ctx);
            CertFreeCRLContext(base_ctx);
            let mut stores = [h.store];
            let cfg = CERT_CHAIN_ENGINE_CONFIG {
                cbSize: size_of::<CERT_CHAIN_ENGINE_CONFIG>() as u32,
                hExclusiveRoot: h.store,
                cAdditionalStore: 1,
                rghAdditionalStore: stores.as_mut_ptr(),
                dwUrlRetrievalTimeout: 3000,
                ..Default::default()
            };
            if CertCreateCertificateChainEngine(&cfg, &mut h.engine) == 0 {
                return None;
            }
            let para = CERT_CHAIN_PARA {
                cbSize: size_of::<CERT_CHAIN_PARA>() as u32,
                dwUrlRetrievalTimeout: 3000,
                ..Default::default()
            };
            if CertGetCertificateChain(
                h.engine,
                h.leaf,
                ptr::null(),
                h.store,
                &para,
                CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
                    | CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT,
                ptr::null(),
                &mut h.chain,
            ) == 0
                || h.chain.is_null()
            {
                return None;
            }
            result.trust_error = (*h.chain).TrustStatus.dwErrorStatus;
            if (*h.chain).cChain != 1 || (*h.chain).rgpChain.is_null() {
                return Some(result);
            }
            let simple = *(*h.chain).rgpChain;
            if simple.is_null() || (*simple).cElement != 2 || (*simple).rgpElement.is_null() {
                return Some(result);
            }
            let element = *(*simple).rgpElement;
            let root_element = *(*simple).rgpElement.add(1);
            let matches = |e: *const CERT_CHAIN_ELEMENT, expected: &[u8]| {
                if e.is_null() || (*e).pCertContext.is_null() {
                    return false;
                }
                let cert = (*e).pCertContext;
                !(*cert).pbCertEncoded.is_null()
                    && (*cert).cbCertEncoded as usize == expected.len()
                    && slice::from_raw_parts((*cert).pbCertEncoded, expected.len()) == expected
            };
            if !matches(element, leaf) || !matches(root_element, root) {
                return Some(result);
            }
            if element.is_null() || (*element).pRevocationInfo.is_null() {
                return Some(result);
            }
            let rev = (*(*element).pRevocationInfo).pCrlInfo;
            if rev.is_null() {
                return Some(result);
            }
            let digest = |c: *const CRL_CONTEXT| -> Option<[u8; 32]> {
                if c.is_null() || (*c).pbCrlEncoded.is_null() {
                    return None;
                }
                hash(slice::from_raw_parts(
                    (*c).pbCrlEncoded,
                    (*c).cbCrlEncoded as usize,
                ))
            };
            result.base_sha256 = digest((*rev).pBaseCrlContext);
            result.delta_sha256 = digest((*rev).pDeltaCrlContext);
            let expected_base = hash(base);
            let expected_delta = delta.and_then(|d| hash(d));
            result.accepted = result.trust_error == 0
                && expected_base.is_some()
                && result.base_sha256 == expected_base
                && (!result.delta_required || expected_delta.is_some())
                && (delta.is_none()
                    || (expected_delta.is_some() && result.delta_sha256 == expected_delta));
            Some(result)
        };
        match run() {
            Some(v) => v,
            None => {
                result.api_error = GetLastError();
                result
            }
        }
    }
}
