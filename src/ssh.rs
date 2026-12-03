use crate::{Grant, Operation};
use serde::Serialize;
use std::{
    io::{self, Read},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const DEADLINE: Duration = Duration::from_secs(8);
const OUTPUT_CAP: usize = 8 * 1024;

#[derive(Serialize)]
pub(crate) struct Outcome {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

fn command(grant: &Grant, operation: Operation) -> Command {
    let remote = match operation {
        Operation::Load => "/usr/bin/uptime".to_owned(),
        Operation::Disk => "/bin/df -P".to_owned(),
        Operation::ServiceStatus => format!(
            "/usr/bin/systemctl show --no-pager --property=ActiveState,SubState -- {}",
            grant.service.as_deref().expect("validated service grant")
        ),
    };
    let mut command = Command::new("/usr/bin/ssh");
    if let Some(config) = &grant.ssh_config {
        command.arg("-F").arg(config);
    }
    command
        .args(["-T", "-S", "none"])
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "VerifyHostKeyDNS=no",
            "-o",
            "KnownHostsCommand=none",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "ProxyCommand=none",
            "-o",
            "ProxyJump=none",
            "-o",
            "RemoteCommand=none",
            "-o",
            "RequestTTY=no",
            "-o",
            "ControlMaster=no",
            "-o",
            "SessionType=default",
            "-o",
            "AddKeysToAgent=no",
            "-o",
            "ConnectTimeout=4",
            "-o",
            "ConnectionAttempts=1",
        ])
        .arg("--")
        .arg(&grant.host)
        .arg(remote)
        .env_remove("SSH_ASKPASS")
        .env_remove("SSH_ASKPASS_REQUIRE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

pub(crate) fn spawn(grant: &Grant, operation: Operation) -> io::Result<std::process::Child> {
    command(grant, operation).spawn()
}

pub(crate) fn wait(mut child: std::process::Child) -> io::Result<Outcome> {
    let out = capture(child.stdout.take().expect("piped stdout"));
    let err = capture(child.stderr.take().expect("piped stderr"));
    let mut timed_out = false;
    let deadline = Instant::now() + DEADLINE;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                timed_out = true;
                let _ = child.kill();
                break child.wait()?;
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
    };
    let (stdout, stdout_cut) = collect(out)?;
    let (stderr, stderr_cut) = collect(err)?;
    Ok(Outcome {
        exit_code: status.code(),
        timed_out,
        stdout,
        stderr,
        truncated: stdout_cut || stderr_cut,
    })
}

type Captured = io::Result<(String, bool)>;

fn capture(mut reader: impl Read + Send + 'static) -> mpsc::Receiver<Captured> {
    let (send, receive) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = send.send(read_capped(&mut reader));
    });
    receive
}

fn read_capped(reader: &mut impl Read) -> Captured {
    let mut bytes = Vec::with_capacity(OUTPUT_CAP);
    let mut chunk = [0; 4096];
    let mut truncated = false;
    loop {
        let size = reader.read(&mut chunk)?;
        if size == 0 {
            return Ok((String::from_utf8_lossy(&bytes).into_owned(), truncated));
        }
        let remaining = OUTPUT_CAP - bytes.len();
        bytes.extend_from_slice(&chunk[..remaining.min(size)]);
        truncated |= size > remaining;
    }
}

fn collect(receiver: mpsc::Receiver<Captured>) -> Captured {
    receiver
        .recv_timeout(Duration::from_secs(1))
        .map_err(io::Error::other)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_commands_and_transport_flags_are_fixed() {
        let grant = Grant {
            host: "staging".into(),
            run_dir: "/tmp/test".into(),
            audit: "/tmp/audit".into(),
            allow: vec![Operation::Load, Operation::Disk, Operation::ServiceStatus],
            ttl: Duration::from_secs(60),
            service: Some("app@north.service".into()),
            ssh_config: None,
        };
        for (op, expected) in [
            (Operation::Load, "/usr/bin/uptime"),
            (Operation::Disk, "/bin/df -P"),
            (
                Operation::ServiceStatus,
                "/usr/bin/systemctl show --no-pager --property=ActiveState,SubState -- app@north.service",
            ),
        ] {
            let command = command(&grant, op);
            assert_eq!(command.get_program(), "/usr/bin/ssh");
            let args: Vec<_> = command.get_args().collect();
            assert_eq!(args[args.len() - 3..], ["--", "staging", expected]);
            for flag in [
                "StrictHostKeyChecking=yes", "ClearAllForwardings=yes", "ForwardAgent=no",
                "ProxyCommand=none", "ProxyJump=none", "RemoteCommand=none", "RequestTTY=no",
            ] {
                assert!(args.iter().any(|arg| *arg == flag));
            }
        }
    }

    #[test]
    fn bounded_capture_drains_but_only_keeps_the_prefix() {
        let bytes = vec![b'x'; OUTPUT_CAP * 2];
        let (captured, truncated) = read_capped(&mut &bytes[..]).unwrap();
        assert_eq!(captured.len(), OUTPUT_CAP);
        assert!(truncated);
    }
}
