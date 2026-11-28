use std::{
    fs,
    os::unix::process::CommandExt,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    sys::{
        signal::{Signal, killpg},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::Pid,
};
use signal_hook::{
    SigId,
    consts::{SIGINT, SIGTERM},
};

use crate::Result;

const POLL: Duration = Duration::from_millis(20);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

struct Signals {
    received: Arc<AtomicUsize>,
    registrations: Vec<SigId>,
}

impl Signals {
    fn install() -> Result<Self> {
        let mut signals = Self {
            received: Arc::new(AtomicUsize::new(0)),
            registrations: Vec::new(),
        };
        for signal in [SIGTERM, SIGINT] {
            signals
                .registrations
                .push(signal_hook::flag::register_usize(
                    signal,
                    Arc::clone(&signals.received),
                    usize::try_from(signal).unwrap_or_default(),
                )?);
        }
        Ok(signals)
    }

    fn signal(&self) -> Option<Signal> {
        let number = i32::try_from(self.received.load(Ordering::Relaxed)).ok()?;
        Signal::try_from(number).ok()
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
    }
}

#[derive(Default)]
struct Children {
    processes: Vec<Pid>,
}

impl Children {
    fn spawn(&mut self, command: &mut Command) -> Result<()> {
        // Each service gets its own group so shutdown reaches its workers.
        let child = command.process_group(0).spawn()?;
        self.processes
            .push(Pid::from_raw(i32::try_from(child.id())?));
        // waitpid below owns reaping, including adopted descendants when PID 1.
        drop(child);
        Ok(())
    }

    fn signal(&self, signal: Signal) {
        for &pid in &self.processes {
            if let Err(error) = killpg(pid, signal)
                && error != Errno::ESRCH
            {
                eprintln!("nginx-runtime: signal {pid}: {error}");
            }
        }
    }

    fn poll(&self) -> Result<(Option<u8>, bool)> {
        let mut exit = None;
        loop {
            match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::Exited(pid, code)) if self.processes.contains(&pid) => {
                    exit.get_or_insert(if code == 0 {
                        1
                    } else {
                        u8::try_from(code).unwrap_or(1)
                    });
                }
                Ok(WaitStatus::Signaled(pid, signal, _)) if self.processes.contains(&pid) => {
                    exit.get_or_insert(128 + signal as u8);
                }
                Ok(WaitStatus::StillAlive) => return Ok((exit, false)),
                Err(Errno::ECHILD) => return Ok((exit, true)),
                Err(Errno::EINTR) => continue,
                Err(error) => return Err(error.into()),
                _ => {}
            }
        }
    }

    fn stop(&mut self, signal: Signal, timeout: Duration) -> Result<()> {
        if self.processes.is_empty() {
            return Ok(());
        }
        self.signal(signal);
        let deadline = Instant::now() + timeout;
        loop {
            let (_, finished) = self.poll()?;
            if finished {
                self.processes.clear();
                return Ok(());
            }
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(POLL);
        }
        self.signal(Signal::SIGKILL);
        let deadline = Instant::now() + Duration::from_secs(1);
        while !self.poll()?.1 {
            if Instant::now() >= deadline {
                return Err("children did not stop after SIGKILL".into());
            }
            thread::sleep(POLL);
        }
        self.processes.clear();
        Ok(())
    }
}

impl Drop for Children {
    fn drop(&mut self) {
        if let Err(error) = self.stop(Signal::SIGTERM, STOP_TIMEOUT) {
            eprintln!("nginx-runtime: cleanup: {error}");
        }
    }
}

fn monitor(children: &mut Children, signals: &Signals, deadline: Option<Instant>) -> Result<u8> {
    loop {
        if let Some(signal) = signals.signal() {
            children.stop(signal, STOP_TIMEOUT)?;
            return Ok(0);
        }
        if let Some(code) = children.poll()?.0 {
            return Ok(code);
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err("supervisor deadline exceeded".into());
        }
        thread::sleep(POLL);
    }
}

pub fn run() -> Result<u8> {
    let signals = Signals::install()?;
    fs::create_dir_all("/tmp/nginx-runtime")?;

    // Validate with a bounded wait before starting either long-running service.
    let mut validation = Children::default();
    validation.spawn(Command::new("nginx").arg("-t"))?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(signal) = signals.signal() {
            validation.stop(signal, STOP_TIMEOUT)?;
            return Ok(0);
        }
        match waitpid(validation.processes[0], Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(_, 0)) => break,
            Ok(WaitStatus::StillAlive) => {}
            Err(Errno::EINTR) => continue,
            Ok(status) => {
                return Err(format!("nginx configuration validation failed: {status:?}").into());
            }
            Err(error) => return Err(error.into()),
        }
        if Instant::now() >= deadline {
            return Err("nginx configuration validation timed out".into());
        }
        thread::sleep(POLL);
    }
    validation.processes.clear();
    if signals.signal().is_some() {
        return Ok(0);
    }
    let mut children = Children::default();
    children.spawn(Command::new("nginx").args(["-g", "daemon off;"]))?;
    // Grafana Live's WebSocket path runs through the guard; if it dies the
    // supervisor exits (any child exit is fatal) rather than serve without it.
    children.spawn(&mut Command::new("/usr/local/bin/ws-guard"))?;
    monitor(&mut children, &signals, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::signal::kill;
    use std::env;

    #[test]
    fn supervises_exit_signals_spawn_failure_and_forced_shutdown() {
        for scenario in [
            "clean", "failure", "second", "spawn", "term", "int", "stubborn",
        ] {
            let status = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "supervisor::tests::child_supervisor",
                    "--ignored",
                    "--nocapture",
                ])
                .env("SUPERVISOR_TEST_SCENARIO", scenario)
                .status()
                .unwrap();
            assert!(status.success(), "scenario {scenario}");
        }
    }

    #[test]
    #[ignore = "executed in a separate process so waitpid cannot reap other tests"]
    fn child_supervisor() {
        let scenario = env::var("SUPERVISOR_TEST_SCENARIO").unwrap();
        let signals = Signals::install().unwrap();
        let mut children = Children::default();
        let first = match scenario.as_str() {
            "clean" => "exit 0",
            "failure" => "exit 7",
            "stubborn" => "trap '' TERM; exec sleep 30",
            _ => "exec sleep 30",
        };
        children
            .spawn(Command::new("sh").args(["-c", first]))
            .unwrap();
        if scenario == "spawn" {
            assert!(
                children
                    .spawn(&mut Command::new("/nonexistent-nginx-test-executable"))
                    .is_err()
            );
        } else {
            children
                .spawn(Command::new("sh").args([
                    "-c",
                    if scenario == "second" {
                        "exit 9"
                    } else {
                        "exec sleep 30"
                    },
                ]))
                .unwrap();
            if matches!(scenario.as_str(), "term" | "int") {
                let signal = if scenario == "term" {
                    Signal::SIGTERM
                } else {
                    Signal::SIGINT
                };
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(100));
                    kill(Pid::this(), signal).unwrap();
                });
            }
            if scenario == "stubborn" {
                thread::sleep(Duration::from_millis(100));
                children
                    .stop(Signal::SIGTERM, Duration::from_millis(100))
                    .unwrap();
            } else {
                let code = monitor(
                    &mut children,
                    &signals,
                    Some(Instant::now() + Duration::from_secs(3)),
                )
                .unwrap();
                let expected = match scenario.as_str() {
                    "clean" => 1,
                    "failure" => 7,
                    "second" => 9,
                    _ => 0,
                };
                assert_eq!(code, expected);
            }
        }
        let pids = children.processes.clone();
        drop(children);
        for pid in pids {
            assert_eq!(kill(pid, None), Err(Errno::ESRCH));
        }
        assert_eq!(
            waitpid(None, Some(WaitPidFlag::WNOHANG)),
            Err(Errno::ECHILD)
        );
    }
}
