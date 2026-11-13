//! LAB_ONLY deterministic orchestrator; no consensus, networking, or physical fencing.
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

struct Process {
    role: &'static str,
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
impl Process {
    fn start(role: &'static str) -> Self {
        Self::start_with_journal(role, None)
    }
    fn start_with_journal(role: &'static str, journal: Option<&Path>) -> Self {
        Self::start_with_paths(role, journal.into_iter().collect())
    }
    fn start_with_paths(role: &'static str, paths: Vec<&Path>) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ha-lab-worker"));
        command.arg(role);
        for path in paths {
            command.arg(path);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self {
            role,
            child,
            input,
            output,
        }
    }
    fn call(&mut self, command: &str) -> String {
        writeln!(self.input, "{command}").unwrap();
        self.input.flush().unwrap();
        let mut response = String::new();
        assert_ne!(self.output.read_line(&mut response).unwrap(), 0);
        let response = response.trim().to_owned();
        println!("LAB_ONLY {} > {} < {}", self.role, command, response);
        response
    }
    fn crash(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        println!("LAB_ONLY {} > KILL < PROCESS_EXITED", self.role);
    }
    fn stop(mut self) {
        assert_eq!(self.call("STOP"), format!("STOPPED {}", self.role));
        assert!(self.child.wait().unwrap().success());
    }
}

fn access_fixture(name: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("kvp-ha-access-{name}-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let primary = dir.join("access.log");
    let guard = dir.join("guard.log");
    for path in [&primary, &guard] {
        let mut file = std::fs::File::create_new(path).unwrap();
        file.write_all(b"0 0 - 0 0\n").unwrap();
        file.sync_all().unwrap();
    }
    (dir, primary, guard)
}

fn durable_access(primary: &Path, guard: &Path) -> Process {
    Process::start_with_paths("ACCESS_DURABLE", vec![primary, guard])
}

fn access_start_fails(primary: &Path, guard: &Path) -> bool {
    !Command::new(env!("CARGO_BIN_EXE_ha-lab-worker"))
        .arg("ACCESS_DURABLE")
        .arg(primary)
        .arg(guard)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

fn witness_start_fails(journal: &Path) -> bool {
    !Command::new(env!("CARGO_BIN_EXE_ha-lab-worker"))
        .arg("WITNESS_DURABLE")
        .arg(journal)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

#[test]
fn witness_exclusive_owner_preserves_votes_through_stop_and_crash() {
    let (dir, _, _) = access_fixture("witness-owners");
    let journal = dir.join("witness.log");
    std::fs::write(&journal, b"1 A\n").unwrap();
    let alias = dir.join("witness-alias.log");
    std::fs::hard_link(&journal, &alias).unwrap();
    let mut first = Process::start_with_journal("WITNESS_DURABLE", Some(&journal));
    assert_eq!(first.call("VOTE A 1"), "VOTE WITNESS A 1");
    assert!(witness_start_fails(&journal));
    assert!(witness_start_fails(&alias));
    assert_eq!(first.call("VOTE B 1"), "DENY VOTE");
    first.stop();
    assert_eq!(std::fs::read(&journal).unwrap(), b"1 A\n");

    let mut second = Process::start_with_journal("WITNESS_DURABLE", Some(&alias));
    assert_eq!(second.call("VOTE B 1"), "DENY VOTE");
    assert_eq!(second.call("VOTE B 2"), "VOTE WITNESS B 2");
    assert!(witness_start_fails(&journal));
    second.crash();
    assert_eq!(std::fs::read(&journal).unwrap(), b"1 A\n2 B\n");
    let mut recovered = Process::start_with_journal("WITNESS_DURABLE", Some(&journal));
    assert_eq!(recovered.call("VOTE A 2"), "DENY VOTE");
    assert_eq!(recovered.call("VOTE B 2"), "VOTE WITNESS B 2");
    assert_eq!(recovered.call("VOTE A 3"), "VOTE WITNESS A 3");
    recovered.stop();
    assert_eq!(std::fs::read(&journal).unwrap(), b"1 A\n2 B\n3 A\n");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn witness_rejects_ambiguous_and_oversized_journals_without_rewriting_them() {
    let (dir, _, _) = access_fixture("witness-invalid");
    let journal = dir.join("witness.log");
    assert!(witness_start_fails(&journal));
    for contents in [
        b"01 A\n".as_slice(),
        b"1  A\n",
        b"1 A\r\n",
        b"1 A\n\n",
        b"1 A\n2 B",
    ] {
        std::fs::write(&journal, contents).unwrap();
        assert!(witness_start_fails(&journal));
        assert_eq!(std::fs::read(&journal).unwrap(), contents);
    }
    let too_large = vec![b'X'; 1024 * 1024 + 1];
    std::fs::write(&journal, &too_large).unwrap();
    assert!(witness_start_fails(&journal));
    assert_eq!(std::fs::read(&journal).unwrap(), too_large);
    assert!(witness_start_fails(&dir));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn witness_does_not_acknowledge_vote_that_would_overflow_journal() {
    let (dir, _, _) = access_fixture("witness-full");
    let journal = dir.join("witness.log");
    let mut bytes = Vec::with_capacity(1024 * 1024);
    let mut term = 1u64;
    loop {
        let next = format!("{term} A\n");
        if bytes.len() + next.len() > 1024 * 1024 {
            break;
        }
        bytes.extend_from_slice(next.as_bytes());
        term += 1;
    }
    std::fs::write(&journal, &bytes).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ha-lab-worker"))
        .arg("WITNESS_DURABLE")
        .arg(&journal)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "VOTE A {term}").unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert_eq!(std::fs::read(&journal).unwrap(), bytes);
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn witness_refuses_final_symlink_and_nonregular_file() {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};
    let (dir, _, _) = access_fixture("witness-nonregular");
    let target = dir.join("witness.log");
    std::fs::write(&target, b"1 A\n").unwrap();
    let link = dir.join("link.log");
    symlink(&target, &link).unwrap();
    assert!(witness_start_fails(&link));
    assert_eq!(std::fs::read(&target).unwrap(), b"1 A\n");
    let fifo = dir.join("fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: name is a valid nul-terminated local path in this temporary fixture.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert!(witness_start_fails(&fifo));
    std::fs::remove_dir_all(dir).unwrap();
}

// An opt-in local fixture validates fail-closed behavior on an observed
// unsupported filesystem (e.g. WSL 9p). Never targets a real deployment path.
#[cfg(target_os = "linux")]
#[test]
fn witness_rejects_unqualified_filesystem_when_fixture_is_supplied() {
    let Some(root) = std::env::var_os("KVP_HA_UNSUPPORTED_FIXTURE_ROOT") else {
        return;
    };
    let dir =
        std::path::PathBuf::from(root).join(format!("kvp-ha-unsupported-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let journal = dir.join("witness.log");
    std::fs::write(&journal, b"1 A\n").unwrap();
    assert!(witness_start_fails(&journal));
    assert_eq!(std::fs::read(&journal).unwrap(), b"1 A\n");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn access_restart_stays_closed_and_rejects_old_epoch_and_unfenced_owner() {
    let (dir, primary, guard) = access_fixture("restart");
    let mut access = durable_access(&primary, &guard);
    assert_eq!(access.call("ENABLE A 1"), "ENABLED A 1");
    assert_eq!(access.call("CHECK A 1"), "ALLOW A 1");
    access.crash();
    let mut access = durable_access(&primary, &guard);
    assert_eq!(access.call("CHECK A 1"), "DENY A 1");
    assert_eq!(access.call("ENABLE A 1"), "ERROR");
    assert_eq!(access.call("ENABLE B 2"), "ERROR");
    assert_eq!(access.call("FENCE A"), "FENCED A");
    access.crash();
    let mut access = durable_access(&primary, &guard);
    assert_eq!(access.call("CHECK A 1"), "DENY A 1");
    assert_eq!(access.call("ENABLE B 2"), "ENABLED B 2");
    assert_eq!(access.call("CHECK B 2"), "ALLOW B 2");
    access.crash();
    let mut access = durable_access(&primary, &guard);
    assert_eq!(access.call("CHECK B 2"), "DENY B 2");
    assert_eq!(access.call("ENABLE A 1"), "ERROR");
    assert_eq!(access.call("ENABLE A 3"), "ERROR");
    access.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn partition_and_crashes_recover_witness_and_fencing_without_old_owner_access() {
    let (dir, primary, guard) = access_fixture("combined-recovery");
    let witness_path = dir.join("witness.log");
    std::fs::File::create_new(&witness_path)
        .unwrap()
        .sync_all()
        .unwrap();
    let mut a = Process::start("A");
    let mut b = Process::start("B");
    let mut witness = Process::start_with_journal("WITNESS_DURABLE", Some(&witness_path));
    let mut access = durable_access(&primary, &guard);

    assert_eq!(witness.call("VOTE A 1"), "VOTE WITNESS A 1");
    assert_eq!(a.call("GRANT 1"), "GRANTED A 1");
    assert_eq!(access.call("ENABLE A 1"), "ENABLED A 1");
    assert_eq!(access.call("CHECK A 1"), "ALLOW A 1");

    // Partition is simulated: A remains alive, but receives no new vote.
    // Both independent simulated authorities crash and restart from disk.
    witness.crash();
    access.crash();
    let mut witness = Process::start_with_journal("WITNESS_DURABLE", Some(&witness_path));
    let mut access = durable_access(&primary, &guard);
    assert_eq!(a.call("STALE_FRAME"), "FRAME A 1");
    assert_eq!(access.call("CHECK A 1"), "DENY A 1");
    assert_eq!(witness.call("VOTE B 1"), "DENY VOTE");
    assert_eq!(access.call("ENABLE B 2"), "ERROR"); // no confirmed fencing

    assert_eq!(witness.call("VOTE B 2"), "VOTE WITNESS B 2");
    assert_eq!(access.call("FENCE A"), "FENCED A");
    assert_eq!(access.call("CHECK A 1"), "DENY A 1");
    // The recorded fence survives an independent access-point crash.
    access.crash();
    let mut access = durable_access(&primary, &guard);
    assert_eq!(access.call("CHECK A 1"), "DENY A 1");
    assert_eq!(b.call("GRANT 2"), "GRANTED B 2");
    assert_eq!(access.call("ENABLE B 2"), "ENABLED B 2");
    assert_eq!(access.call("CHECK B 2"), "ALLOW B 2");
    assert_eq!(access.call("CHECK A 1"), "DENY A 1");
    assert_eq!(access.call("CHECK A 2"), "DENY A 2");
    assert_eq!(access.call("ENABLE A 3"), "ERROR"); // B is not fenced

    witness.crash();
    access.crash();
    let mut witness = Process::start_with_journal("WITNESS_DURABLE", Some(&witness_path));
    let mut access = durable_access(&primary, &guard);
    assert_eq!(witness.call("VOTE A 2"), "DENY VOTE");
    assert_eq!(witness.call("VOTE B 2"), "VOTE WITNESS B 2");
    assert_eq!(access.call("CHECK A 1"), "DENY A 1");
    assert_eq!(access.call("CHECK B 2"), "DENY B 2"); // restart is closed
    assert_eq!(access.call("ENABLE A 3"), "ERROR"); // B still needs fencing
    assert_eq!(a.call("STALE_FRAME"), "FRAME A 1");
    assert_eq!(access.call("CHECK A 1"), "DENY A 1");

    a.stop();
    b.stop();
    witness.stop();
    access.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn access_rejects_single_file_snapshot_rollback_and_incomplete_state() {
    let (dir, primary, guard) = access_fixture("rollback");
    let snapshot = dir.join("old-access.log");
    let mut access = durable_access(&primary, &guard);
    assert_eq!(access.call("ENABLE A 1"), "ENABLED A 1");
    access.crash();
    std::fs::copy(&primary, &snapshot).unwrap();
    let mut access = durable_access(&primary, &guard);
    assert_eq!(access.call("FENCE A"), "FENCED A");
    assert_eq!(access.call("ENABLE B 2"), "ENABLED B 2");
    access.crash();
    std::fs::copy(&snapshot, &primary).unwrap();
    assert!(access_start_fails(&primary, &guard));
    std::fs::copy(&guard, &primary).unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&primary)
        .unwrap()
        .write_all(b"3 3 A 0")
        .unwrap();
    assert!(access_start_fails(&primary, &guard));
    std::fs::remove_file(&guard).unwrap();
    assert!(access_start_fails(&primary, &guard));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn durable_journals_reject_concurrent_owners_and_release_after_exit() {
    let (dir, primary, guard) = access_fixture("exclusive");
    let other = dir.join("other.log");
    std::fs::write(&other, b"0 0 - 0 0\n").unwrap();
    let alias = dir.join("alias.log");
    std::fs::hard_link(&primary, &alias).unwrap();
    let mut access = durable_access(&primary, &guard);
    assert_eq!(access.call("ENABLE A 1"), "ENABLED A 1");
    assert!(access_start_fails(&primary, &guard));
    assert!(access_start_fails(&guard, &primary));
    assert!(access_start_fails(&alias, &other));
    assert!(access_start_fails(&other, &guard));
    assert_eq!(access.call("CHECK A 1"), "ALLOW A 1");
    access.crash();
    let mut restarted = durable_access(&primary, &guard);
    assert_eq!(restarted.call("CHECK A 1"), "DENY A 1");
    restarted.stop();

    let witness_path = dir.join("witness.log");
    std::fs::write(&witness_path, b"").unwrap();
    let mut witness = Process::start_with_journal("WITNESS_DURABLE", Some(&witness_path));
    assert_eq!(witness.call("VOTE A 1"), "VOTE WITNESS A 1");
    let status = Command::new(env!("CARGO_BIN_EXE_ha-lab-worker"))
        .arg("WITNESS_DURABLE")
        .arg(&witness_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
    witness.crash();
    let mut witness = Process::start_with_journal("WITNESS_DURABLE", Some(&witness_path));
    assert_eq!(witness.call("VOTE B 1"), "DENY VOTE");
    witness.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn access_rejects_missing_empty_and_invalid_journals() {
    let (dir, primary, guard) = access_fixture("invalid");
    assert!(access_start_fails(&primary, &primary));
    std::fs::write(&primary, b"").unwrap();
    assert!(access_start_fails(&primary, &guard));
    std::fs::write(&primary, b"0 0 - 0 0\n1 1 A 0 0\n2 0 B 0 0\n").unwrap();
    std::fs::copy(&primary, &guard).unwrap();
    assert!(access_start_fails(&primary, &guard));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn access_rejects_noncanonical_and_oversized_journals_without_rewriting() {
    let (dir, primary, guard) = access_fixture("bounded-invalid");
    for contents in [b"0 0 - 0 0\r\n".as_slice(), b"0 0 - 0 0\n1 1 A 0 0\r\n"] {
        for path in [&primary, &guard] {
            std::fs::write(path, contents).unwrap();
        }
        assert!(access_start_fails(&primary, &guard));
        assert_eq!(std::fs::read(&primary).unwrap(), contents);
        assert_eq!(std::fs::read(&guard).unwrap(), contents);
    }
    let too_large = vec![b'X'; 1024 * 1024 + 1];
    for path in [&primary, &guard] {
        std::fs::write(&primary, b"0 0 - 0 0\n").unwrap();
        std::fs::write(&guard, b"0 0 - 0 0\n").unwrap();
        std::fs::write(path, &too_large).unwrap();
        assert!(access_start_fails(&primary, &guard));
        assert_eq!(std::fs::read(path).unwrap(), too_large);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn access_does_not_acknowledge_or_partially_append_when_journal_is_full() {
    let (dir, primary, guard) = access_fixture("full");
    let mut bytes = b"0 0 - 0 0\n1 1 A 0 0\n".to_vec();
    let (mut sequence, mut epoch, mut fenced) = (1u64, 1u64, false);
    let (command, overflowing_record) = loop {
        let (next_epoch, next_fenced, command) = if fenced {
            (epoch + 1, false, format!("ENABLE A {}", epoch + 1))
        } else {
            (epoch, true, "FENCE A".to_owned())
        };
        let record = format!(
            "{} {next_epoch} A {} 0\n",
            sequence + 1,
            u8::from(next_fenced)
        );
        if bytes.len() + record.len() > 1024 * 1024 {
            break (command, record);
        }
        bytes.extend_from_slice(record.as_bytes());
        sequence += 1;
        epoch = next_epoch;
        fenced = next_fenced;
    };
    for path in [&primary, &guard] {
        std::fs::write(path, &bytes).unwrap();
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_ha-lab-worker"))
        .arg("ACCESS_DURABLE")
        .arg(&primary)
        .arg(&guard)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{command}").unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert_eq!(std::fs::read(&primary).unwrap(), bytes);
    assert_eq!(std::fs::read(&guard).unwrap(), bytes);
    // The full but valid authority can still be read; restart never forwards.
    let mut recovered = durable_access(&primary, &guard);
    assert_eq!(
        recovered.call(&format!("CHECK A {epoch}")),
        format!("DENY A {epoch}")
    );
    recovered.stop();
    // A syntactically valid history beyond the cap is also refused at startup.
    bytes.extend_from_slice(overflowing_record.as_bytes());
    for path in [&primary, &guard] {
        std::fs::write(path, &bytes).unwrap();
    }
    assert!(access_start_fails(&primary, &guard));
    assert_eq!(std::fs::read(&primary).unwrap(), bytes);
    assert_eq!(std::fs::read(&guard).unwrap(), bytes);
    std::fs::remove_dir_all(dir).unwrap();
}
impl Drop for Process {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[test]
fn independent_processes_fence_stale_epoch_after_failure_partition_and_restart() {
    let mut a = Process::start("A");
    let mut b = Process::start("B");
    let mut witness = Process::start("WITNESS");
    let mut access = Process::start("ACCESS");

    // The test orchestrator simulates reachability and counts votes: A + witness.
    assert_eq!(witness.call("VOTE A 1"), "VOTE WITNESS A 1");
    assert_eq!(a.call("GRANT 1"), "GRANTED A 1");
    assert_eq!(access.call("ENABLE A 1"), "ENABLED A 1");
    assert_eq!(access.call("CHECK A 1"), "ALLOW A 1");
    a.crash();

    // Simulated partition: the orchestrator sends no vote request to A.
    // B and the independent witness supply the two simulated votes.
    assert_eq!(witness.call("VOTE B 2"), "VOTE WITNESS B 2");
    assert_eq!(access.call("FENCE A"), "FENCED A");
    // The effect, not just acknowledgement, is observed before granting B.
    assert_eq!(access.call("CHECK A 1"), "DENY A 1");
    assert_eq!(b.call("GRANT 2"), "GRANTED B 2");
    assert_eq!(access.call("ENABLE B 2"), "ENABLED B 2");
    assert_eq!(access.call("CHECK B 2"), "ALLOW B 2");
    let mut a = Process::start("A");
    assert_eq!(a.call("RESTORE_STALE 1"), "RESTORED_CLOSED A 1");
    assert_eq!(a.call("STALE_FRAME"), "FRAME A 1");
    assert_eq!(access.call("CHECK A 1"), "DENY A 1");
    assert_eq!(access.call("CHECK A 2"), "DENY A 2");
    a.stop();
    b.stop();
    witness.stop();
    access.stop();
}

#[test]
fn durable_witness_and_external_access_reject_conflicts_after_restart() {
    let dir = std::env::temp_dir().join(format!(
        "kvp-ha-lab-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let journal = dir.join("witness.log");
    std::fs::File::create_new(&journal)
        .unwrap()
        .sync_all()
        .unwrap();
    let mut a = Process::start("A");
    let mut b = Process::start("B");
    let mut witness = Process::start_with_journal("WITNESS_DURABLE", Some(&journal));
    let mut access = Process::start("ACCESS");
    assert_eq!(witness.call("VOTE A 1"), "VOTE WITNESS A 1");
    assert_eq!(a.call("GRANT 1"), "GRANTED A 1");
    assert_eq!(access.call("ENABLE A 1"), "ENABLED A 1");
    // A simulated conflicting election or a lost fence cannot activate B.
    assert_eq!(witness.call("VOTE B 1"), "DENY VOTE");
    assert_eq!(access.call("ENABLE B 2"), "ERROR");
    assert_eq!(access.call("CHECK A 1"), "ALLOW A 1");
    assert_eq!(access.call("CHECK B 2"), "DENY B 2");
    witness.crash();
    let mut witness = Process::start_with_journal("WITNESS_DURABLE", Some(&journal));
    assert_eq!(witness.call("VOTE B 1"), "DENY VOTE");
    assert_eq!(witness.call("VOTE A 1"), "VOTE WITNESS A 1");
    assert_eq!(witness.call("VOTE B 2"), "VOTE WITNESS B 2");
    assert_eq!(access.call("FENCE A"), "FENCED A");
    // An independent process checks the actual access point before activation.
    assert_eq!(access.call("CHECK A 1"), "DENY A 1");
    assert_eq!(b.call("GRANT 2"), "GRANTED B 2");
    assert_eq!(access.call("ENABLE B 2"), "ENABLED B 2");
    assert_eq!(access.call("CHECK A 1"), "DENY A 1");
    assert_eq!(access.call("CHECK B 2"), "ALLOW B 2");
    assert_eq!(access.call("ENABLE A 1"), "ERROR");
    a.stop();
    b.stop();
    witness.stop();
    access.stop();
    std::fs::remove_file(journal).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn witness_fails_closed_on_missing_or_incomplete_journal() {
    let dir = std::env::temp_dir().join(format!(
        "kvp-ha-corrupt-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let journal = dir.join("witness.log");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_ha-lab-worker"))
            .arg("WITNESS_DURABLE")
            .arg(&journal)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
    };
    assert!(!run().success());
    std::fs::write(&journal, b"1 A\n2 B").unwrap();
    assert!(!run().success());
    std::fs::write(&journal, b"2 A\n1 B\n").unwrap();
    assert!(!run().success());
    std::fs::remove_file(journal).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
