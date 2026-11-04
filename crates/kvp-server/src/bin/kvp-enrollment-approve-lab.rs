//! Approbation manuelle LAB_ONLY : le signataire s'exécute hors du service Web.
use kvp_policy::{propose_enrollment, EnrollmentProposal, RevisionStore, VerifiedPolicy};
use kvp_server::enrollment::EnrollmentRequest;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn write_new(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    request_hash: String,
    policy_hash: String,
    expires_at: u64,
    document: Vec<u8>,
    signature: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    prepared: Prepared,
    signature: Vec<u8>,
}

fn write_or_check(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            if std::fs::symlink_metadata(path)?.file_type().is_symlink()
                || std::fs::read(path)? != bytes
            {
                Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "artefact différent",
                ))
            } else {
                Ok(())
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let temporary = format!("{}.{}.tmp", path, std::process::id());
            write_new(&temporary, bytes)?;
            std::fs::rename(&temporary, path)?;
            #[cfg(unix)]
            std::fs::File::open(
                Path::new(path)
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?
            .sync_all()?;
            Ok(())
        }
        Err(error) => Err(error),
    }
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 11 {
        return Err("Usage : kvp-enrollment-approve-lab INTENTION_JSON POLICY_JSON SIGNATURE CLE_PUBLIQUE CLE_PRIVEE_PKCS8 JOURNAL_SIGNATAIRE SECRET_JOURNAL EXPIRATION_UNIX SORTIE_JSON SORTIE_SIGNATURE".into());
    }
    let request: EnrollmentRequest = serde_json::from_slice(&std::fs::read(&args[1])?)?;
    let (cert, mac) = request
        .certificate_and_mac()
        .map_err(|_| "intention invalide")?;
    let policy = std::fs::read(&args[2])?;
    let signature = std::fs::read(&args[3])?;
    let public = std::fs::read(&args[4])?;
    if std::fs::symlink_metadata(&args[5])?
        .file_type()
        .is_symlink()
    {
        return Err("clé privée : lien refusé".into());
    }
    // PKCS#8 v1 omits the public key. ring derives it; compare it against the
    // explicitly configured authority key before signing or opening its journal.
    let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&std::fs::read(&args[5])?)
        .map_err(|_| "clé privée invalide")?;
    if key.public_key().as_ref() != public {
        return Err("clé publique différente".into());
    }
    let secret = std::fs::read(&args[7])?;
    let mut store =
        RevisionStore::open(Path::new(&args[6]), &request.organization, &public, &secret)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    // Recovery must not bypass verification of the supplied effective policy.
    UnparsedPublicKey::new(&ED25519, &public)
        .verify(&policy, &signature)
        .map_err(|_| "signature de politique invalide")?;
    let base: kvp_policy::Policy = serde_json::from_slice(&policy)?;
    if base.organization_id != request.organization
        || now < base.issued_at
        || now >= base.expires_at
    {
        return Err("politique de base expirée ou hors organisation".into());
    }
    let expires_at: u64 = args[8].parse()?;
    if expires_at <= now {
        return Err("expiration déjà atteinte".into());
    }
    let pending = format!("{}.approval.pending", args[9]);
    let prepared = if Path::new(&pending).exists() {
        if std::fs::symlink_metadata(&pending)?
            .file_type()
            .is_symlink()
        {
            return Err("préparation : lien refusé".into());
        }
        let sealed: Sealed = serde_json::from_slice(&std::fs::read(&pending)?)?;
        let encoded = serde_json::to_vec(&sealed.prepared)?;
        UnparsedPublicKey::new(&ED25519, &public)
            .verify(&encoded, &sealed.signature)
            .map_err(|_| "préparation altérée")?;
        if sealed.prepared.request_hash != kvp_policy::fingerprint(&serde_json::to_vec(&request)?)
            || sealed.prepared.policy_hash != kvp_policy::fingerprint(&policy)
            || sealed.prepared.expires_at != expires_at
        {
            return Err("préparation associée à une autre intention".into());
        }
        sealed.prepared
    } else {
        let current = VerifiedPolicy::verify_and_commit(
            &policy,
            &signature,
            &public,
            &request.organization,
            now,
            &mut store,
        )?;
        let acl: Vec<_> = request
            .acl
            .iter()
            .map(|a| (a.from_port, a.to_port))
            .collect();
        let proposal = EnrollmentProposal {
            organization: &request.organization,
            hub_id: &request.hub_id,
            port_id: request.port_id,
            vlan_id: request.vlan_id,
            client_id: &request.client_id,
            mac,
            certificate_der: &cert,
            certificate_thumbprint: &request.certificate_thumbprint,
            acl: &acl,
        };
        let next = propose_enrollment(&current, &proposal, now, expires_at)?;
        if next
            .bindings
            .last()
            .is_none_or(|b| b.vlan_id != request.vlan_id)
        {
            return Err("VLAN incompatible".into());
        }
        let document = serde_json::to_vec(&next)?;
        let prepared = Prepared {
            request_hash: kvp_policy::fingerprint(&serde_json::to_vec(&request)?),
            policy_hash: kvp_policy::fingerprint(&policy),
            expires_at,
            signature: key.sign(&document).as_ref().to_vec(),
            document,
        };
        let seal = key.sign(&serde_json::to_vec(&prepared)?).as_ref().to_vec();
        let sealed = serde_json::to_vec(&Sealed {
            prepared,
            signature: seal,
        })?;
        let temporary = format!("{}.{}.tmp", pending, std::process::id());
        write_new(&temporary, &sealed)?;
        std::fs::rename(&temporary, &pending)?;
        #[cfg(unix)]
        std::fs::File::open(
            Path::new(&pending)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
        serde_json::from_slice::<Sealed>(&sealed)?.prepared
    };
    // Journal first; recovery reuses the identical sealed document and signature.
    VerifiedPolicy::verify_and_commit(
        &prepared.document,
        &prepared.signature,
        &public,
        &request.organization,
        now,
        &mut store,
    )?;
    write_or_check(&args[9], &prepared.document)?;
    write_or_check(&args[10], &prepared.signature)?;
    let published: kvp_policy::Policy = serde_json::from_slice(&prepared.document)?;
    println!("LAB_ONLY signé : révision {}", published.revision);
    Ok(())
}
fn main() {
    if let Err(err) = run() {
        eprintln!("LAB_ONLY approbation refusée : {err}");
        std::process::exit(1);
    }
}
