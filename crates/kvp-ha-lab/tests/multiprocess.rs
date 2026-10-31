//! LAB_ONLY deterministic orchestrator; no consensus, networking, or physical fencing.
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

struct Process {
    role: &'static str,
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
impl Process {
    fn start(role: &'static str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ha-lab-worker"))
            .arg(role)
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
