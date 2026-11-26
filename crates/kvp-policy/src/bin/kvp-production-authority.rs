//! Explicit owner actions only. This program is not invoked by installation or
//! the engine. No key operation is allowed without an exact pinned approval.
use kvp_policy::{fingerprint, production::*};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn read(path: &str, max: u64) -> Result<Vec<u8>, Error> {
    let path = Path::new(path);
    if !path.is_absolute() {
        return Err(Error::Storage);
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1).custom_flags(0x0020_0000);
    }
    let mut f = options.open(path).map_err(|_| Error::Storage)?;
    let meta = f.metadata().map_err(|_| Error::Storage)?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > max {
        return Err(Error::Storage);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(Error::Storage);
        }
    }
    let mut bytes = Vec::new();
    (&mut f)
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Storage)?;
    if bytes.len() as u64 > max {
        return Err(Error::Storage);
    }
    Ok(bytes)
}
fn now() -> Result<u64, Error> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Time)?
        .as_secs())
}
fn approval(path: &str, pin: &str, op: Operation, now: u64) -> Result<ApprovedAction, Error> {
    ApprovedAction::parse(&read(path, 65536)?, pin, op, now)
}
fn execute(a: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let time = now()?;
    match a.get(1).map(String::as_str) {
        Some("verify") if a.len()==7 => {
            let files=ProductionPolicyFiles{trust_anchor:a[2].as_str().into(),trust_anchor_sha256:a[3].clone(),checkpoint:a[4].as_str().into(),profile_sha256:a[5].clone(),history:a[6].as_str().into(),publication_directory:None};
            let (_,p)=files.verify(time)?;
            println!("{}",serde_json::json!({"verifiedProductionAuthority":true,"revision":p.policy().revision,"policySha256":fingerprint(p.document()),"dataAdmission":false,"nativeValidated":false}));
        },
        Some("create-issuer") if a.len()==7 => {
            // Complete public preflight BEFORE any key generation or key access.
            let approved=approval(&a[2],&a[3],Operation::CreateIssuer,time)?;
            let policy=read(&a[4],1_048_576)?;check_proposal(&approved,&policy,time)?;
            let output=Path::new(&a[6]);
            if !output.is_absolute() || output.exists() || !output.parent().is_some_and(Path::is_dir){return Err(Error::Storage.into());}
            approved.ensure_current()?;
            let public=custody::create(Path::new(&a[5]),&approved)?;
            let mut f=OpenOptions::new().write(true).create_new(true).open(output)?;f.write_all(&public)?;f.sync_all()?;
            println!("{}",serde_json::json!({"issuerPublicKeySha256":fingerprint(&public),"keyCreationApprovalSha256":approved.sha256(),"trustInstalled":false,"genesisIssued":false}));
        },
        Some("genesis" | "advance") if a.len()==9 => {
            let op=if a[1]=="genesis" {Operation::Genesis}else{Operation::Advance};
            let approved=approval(&a[2],&a[3],op,time)?;
            let policy=read(&a[4],1_048_576)?;
            check_proposal(&approved,&policy,time)?;
            let public=read(&a[6],32)?;
            if approved.public_key_sha256()!=Some(fingerprint(&public).as_str()){return Err(Error::Trust.into());}
            let (mut history,trust):(Vec<Publication>,Option<TrustAnchor>)=if op==Operation::Genesis {
                if a[7]!="-" || a[8]!="-" {return Err(Error::Trust.into());} (vec![],None)
            } else {(read_json(Path::new(&a[7]),16*1024*1024)?,Some(read_json(Path::new(&a[8]),65536)?))};
            // Legacy anchors are verification-only. Refuse before opening the
            // publication lock or issuer custody, without rewriting any pin.
            if let Some(anchor) = &trust { anchor.validate_for_issuance()?; }
            // One immutable filename per revision in the custodian's fixed
            // publication directory. Refuse overwrite before touching custody.
            let proposal:serde_json::Value=serde_json::from_slice(&policy)?;
            let revision=proposal["revision"].as_u64().ok_or(Error::Invalid)?;
            let directory=Path::new(&a[5]).parent().ok_or(Error::Storage)?.join("publications");
            if !directory.is_absolute() || !directory.is_dir(){return Err(Error::Storage.into());}
            let outcome = custody::with_publication_store(&directory.join("issuer.lock"), &approved, || {
            let output=directory.join(format!("revision-{revision:020}.json"));
            if output.exists(){return Err(Error::Replay.into());}
            // Never accept an old source file when the issuer directory already
            // contains a newer publication, even with a stale owner request.
            for entry in std::fs::read_dir(&directory).map_err(|_| Error::Storage)? {
                let name=entry.map_err(|_| Error::Storage)?.file_name();let name=name.to_str().ok_or(Error::Storage)?;
                if let Some(n)=name.strip_prefix("revision-").and_then(|s|s.strip_suffix(".json")) {
                    let n:u64=n.parse().map_err(|_|Error::Storage)?;
                    if n>=revision{return Err(Error::Replay.into());}
                }
            }
            approved.ensure_current()?;
            let p=issue(&approved,&policy,&history,trust.as_ref(),now()?,|approval,sign|custody::with_key(Path::new(&a[5]),approval,sign))?;
            let floor=p.checkpoint()?;
            let trust=match trust {Some(t)=>t,None=>genesis_trust(&approved,&p,&public,time)?};
            history.push(p);let profile=serde_json::from_slice::<Statement>(&history.last().ok_or(Error::Invalid)?.document).map_err(|_| Error::Invalid)?.profile_sha256;
            publish_new(&output,&history,&trust,&floor,&profile,now()?)?;
            // Owner must review and deliver these PUBLIC outputs independently.
            // This is not an installed anchor or an external checkpoint service.
                Ok(serde_json::json!({"publication":output,"trustAnchorForOwnerReview":trust,"checkpointForIndependentCustody":floor,"approvalSha256":approved.sha256(),"trustInstalled":false,"historicalContinuity":false,"dataAdmission":false}))
            })?;
            println!("{}", outcome);
        },
        _ => return Err("usage: kvp-production-authority verify TRUST TRUST_SHA256 CHECKPOINT PROFILE_SHA256 HISTORY | create-issuer APPROVAL OWNER_APPROVAL_SHA256 POLICY ISSUER_DPAPI PUBLIC_OUTPUT | genesis APPROVAL OWNER_APPROVAL_SHA256 POLICY ISSUER_DPAPI PUBLIC_KEY - - | advance APPROVAL OWNER_APPROVAL_SHA256 POLICY ISSUER_DPAPI PUBLIC_KEY PREVIOUS_HISTORY TRUST".into()),
    }
    Ok(())
}
fn main() {
    if let Err(e) = execute(&std::env::args().collect::<Vec<_>>()) {
        eprintln!("PRODUCTION_AUTHORITY_REFUSED: {e}");
        std::process::exit(1);
    }
}
