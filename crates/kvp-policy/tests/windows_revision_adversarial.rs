#![cfg(windows)]

// LAB_ONLY : ces secrets publics servent uniquement aux journaux de test.
use kvp_policy::RevisionStore;
use ring::hmac;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

const KEY: [u8; 32] = [42; 32];
const SECRET: [u8; 32] = [21; 32];
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "kvp-revision-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).expect("test directory must not already exist");
        Self(p)
    }
    fn journal(&self) -> PathBuf {
        self.0.join("revision.log")
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn open(path: &Path, secret: &[u8]) -> Result<RevisionStore, kvp_policy::Error> {
    RevisionStore::open(path, "org_lab", &KEY, secret)
}
fn record(revision: u64, previous_tag: &str) -> (String, String) {
    let message = format!(
        "v2 org_lab {revision} {} {} {previous_tag}",
        "1".repeat(64),
        "2".repeat(64)
    );
    let tag = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, &SECRET),
        message.as_bytes(),
    )
    .as_ref()
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect::<String>();
    (format!("{message} {tag}\n"), tag)
}

#[test]
fn process_exclusive_open_and_release() {
    let temp = TestDir::new();
    let path = temp.journal();
    assert!(
        open(&path, &SECRET).is_err(),
        "missing journal must not be recreated"
    );
    assert!(!path.exists());
    fs::write(&path, b"").unwrap();
    let first = open(&path, &SECRET).expect("first open");
    assert!(
        open(&path, &SECRET).is_err(),
        "same process cannot open twice"
    );
    assert!(
        fs::remove_file(&path).is_err(),
        "delete must be denied while held"
    );
    assert!(
        fs::rename(&path, temp.0.join("moved.log")).is_err(),
        "rename must be denied while held"
    );
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_open_rejected", "--nocapture"])
        .env("KVP_REVISION_TEST_CHILD", &path)
        .output()
        .expect("start child test process");
    assert!(
        output.status.success(),
        "child must observe sharing violation"
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "child test must actually execute"
    );
    drop(first);
    assert!(
        open(&path, &SECRET).is_ok(),
        "close releases exclusive access"
    );
}

#[test]
fn child_open_rejected() {
    let Some(path) = std::env::var_os("KVP_REVISION_TEST_CHILD") else {
        return;
    };
    assert!(open(Path::new(&path), &SECRET).is_err());
}

#[test]
fn torn_and_modified_journals_fail_closed() {
    let temp = TestDir::new();
    let path = temp.journal();
    let (first, tag) = record(1, &"0".repeat(64));
    let (second, _) = record(2, &tag);
    let complete = format!("{first}{second}");
    fs::write(&path, &complete).unwrap();
    assert!(open(&path, &SECRET).is_ok());
    for cut in [1, second.len() / 2, second.len() - 1] {
        fs::write(&path, &complete.as_bytes()[..first.len() + cut]).unwrap();
        assert!(
            open(&path, &SECRET).is_err(),
            "partial final record at {cut}"
        );
    }
    let (repeated, _) = record(1, &tag);
    fs::write(&path, format!("{first}{repeated}")).unwrap();
    assert!(open(&path, &SECRET).is_err(), "revision must increase");
    let mut tampered = complete.into_bytes();
    tampered[first.len() + 12] ^= 1;
    fs::write(&path, tampered).unwrap();
    assert!(
        open(&path, &SECRET).is_err(),
        "modified authenticated record"
    );
    fs::write(&path, first.replace("\n", "\r\n")).unwrap();
    assert!(
        open(&path, &SECRET).is_err(),
        "inserted CR changes authenticated bytes"
    );
    fs::write(&path, &first).unwrap();
    assert!(open(&path, &[22; 32]).is_err(), "wrong journal HMAC key");
}

#[test]
fn authentic_prefix_rollback_is_not_detectable_by_this_journal() {
    let temp = TestDir::new();
    let path = temp.journal();
    let (first, tag) = record(1, &"0".repeat(64));
    let (second, _) = record(2, &tag);
    fs::write(&path, format!("{first}{second}")).unwrap();
    assert!(open(&path, &SECRET).is_ok());
    fs::write(&path, &first).unwrap();
    // A valid earlier snapshot retains a valid chain and is indistinguishable
    // without an independent trusted monotonic anchor or protected storage.
    assert!(open(&path, &SECRET).is_ok());
}
