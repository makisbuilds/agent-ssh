use crate::{ssh, Grant, Operation, Request, Response};
use serde_json::{json, Value};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, BufRead, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_REQUEST: usize = 4096;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

struct Gate {
    audit: File,
    deadline: Instant,
    revoked: bool,
    quit: bool,
    request_id: u64,
}

impl Gate {
    fn record(&mut self, mut event: Value) -> io::Result<()> {
        event["time_ms"] = json!(SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis());
        serde_json::to_writer(&mut self.audit, &event)?;
        self.audit.write_all(b"\n")?;
        self.audit.sync_data()
    }
}

pub(crate) fn serve(grant: Grant) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(&grant.run_dir)?;
    let _directory = RuntimeDirectory(&grant.run_dir);
    let socket = grant.run_dir.join("agent.sock");
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    let audit = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&grant.audit)?;
    let mut gate = Gate {
        audit,
        deadline: Instant::now() + grant.ttl,
        revoked: false,
        quit: false,
        request_id: 0,
    };
    gate.record(json!({
        "event": "grant_opened", "host": grant.host, "ttl_seconds": grant.ttl.as_secs(),
        "allowed": grant.allow.iter().map(|op| op.name()).collect::<Vec<_>>(),
        "service": grant.service,
    }))?;
    let gate = Arc::new(Mutex::new(gate));
    control(Arc::clone(&gate));
    eprintln!("Ready on {}. Type revoke or quit.", socket.display());

    while !lock(&gate)?.quit {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let request = read_request(&mut stream);
                let response = handle(&grant, &gate, request)?;
                // A caller that disconnects cannot prevent requested actions being audited.
                if stream.set_write_timeout(Some(REQUEST_TIMEOUT)).is_ok() {
                    let _ = serde_json::to_writer(&mut stream, &response);
                    let _ = stream.write_all(b"\n");
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

struct RuntimeDirectory<'a>(&'a Path);

impl Drop for RuntimeDirectory<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("agent.sock"));
        let _ = fs::remove_dir(self.0);
    }
}

fn lock(gate: &Mutex<Gate>) -> io::Result<std::sync::MutexGuard<'_, Gate>> {
    gate.lock()
        .map_err(|_| io::Error::other("grant state lock failed"))
}

fn control(gate: Arc<Mutex<Gate>>) {
    thread::spawn(move || {
        for line in io::stdin().lock().lines().map_while(Result::ok) {
            let quit = match line.trim() {
                "revoke" => false,
                "quit" => true,
                _ => continue,
            };
            let Ok(mut gate) = lock(&gate) else { return };
            gate.revoked = true;
            gate.quit = quit;
            let action = if quit {
                "broker_stopped"
            } else {
                "grant_revoked"
            };
            if let Err(error) = gate.record(json!({"event": action})) {
                eprintln!("Could not write audit record: {error}");
            }
            eprintln!("{}", if quit { "Stopping." } else { "Grant revoked." });
            if quit {
                break;
            }
        }
    });
}

fn read_request(stream: &mut UnixStream) -> Option<Request> {
    stream.set_nonblocking(false).ok()?;
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut payload = Vec::with_capacity(256);
    let mut buffer = [0; 512];
    loop {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        stream.set_read_timeout(Some(remaining)).ok()?;
        let count = stream.read(&mut buffer).ok()?;
        if count == 0 {
            return serde_json::from_slice(&payload).ok();
        }
        if payload.len() + count > MAX_REQUEST {
            return None;
        }
        payload.extend_from_slice(&buffer[..count]);
    }
}

fn handle(grant: &Grant, gate: &Mutex<Gate>, request: Option<Request>) -> io::Result<Response> {
    let operation = request
        .as_ref()
        .and_then(|request| Operation::parse(&request.operation));
    let mut guard = lock(gate)?;
    guard.request_id += 1;
    let id = guard.request_id;
    let name = operation.map(Operation::name);
    let denial = if guard.revoked {
        Some("revoked")
    } else if Instant::now() >= guard.deadline {
        Some("expired")
    } else if request.is_none() {
        Some("invalid_request")
    } else if operation.is_none() {
        Some("unknown_operation")
    } else if !operation.is_some_and(|op| grant.allow.contains(&op)) {
        Some("not_granted")
    } else {
        None
    };
    if let Some(reason) = denial {
        guard.record(json!({
            "event": "request_denied", "request_id": id, "operation": name, "reason": reason
        }))?;
        return Ok(Response {
            decision: "denied",
            reason,
            result: None,
        });
    }

    guard.record(json!({"event": "request_allowed", "request_id": id, "operation": name}))?;
    // Recording, authorising and launching are serialized with operator revocation.
    // Disk sync could cross the expiry boundary, so check it again before spawning.
    if Instant::now() >= guard.deadline {
        guard.record(json!({
            "event": "request_denied", "request_id": id, "operation": name, "reason": "expired"
        }))?;
        return Ok(Response {
            decision: "denied",
            reason: "expired",
            result: None,
        });
    }
    let child = ssh::spawn(grant, operation.expect("authorised operation"));
    drop(guard);

    let outcome = child.and_then(ssh::wait);
    let (reason, code, result) = match outcome {
        Ok(result) if result.timed_out => ("timeout", result.exit_code, Some(result)),
        Ok(result) if result.exit_code == Some(0) => ("completed", result.exit_code, Some(result)),
        Ok(result) => ("nonzero_exit", result.exit_code, Some(result)),
        Err(_) => ("ssh_unavailable", None, None),
    };
    lock(gate)?.record(json!({
        "event": "request_finished", "request_id": id, "operation": name,
        "reason": reason, "exit_code": code, "truncated": result.as_ref().is_some_and(|r| r.truncated)
    }))?;
    Ok(Response {
        decision: if reason == "completed" {
            "ok"
        } else {
            "ssh_error"
        },
        reason,
        result,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_accepts_only_a_bounded_request_with_an_operation() {
        for (input, expected) in [
            (br#"{"operation":"load"}"#.as_slice(), Some("load")),
            (br#"{"operation":"load","host":"other"}"#.as_slice(), None),
            (br#"{"operation":"load","arguments":[]}"#.as_slice(), None),
            (br#"{"operation":"load"} {}"#.as_slice(), None),
            (&[b'x'; MAX_REQUEST + 1][..], None),
        ] {
            let (mut receiver, mut sender) = UnixStream::pair().unwrap();
            sender.write_all(input).unwrap();
            sender.shutdown(std::net::Shutdown::Write).unwrap();
            let request = read_request(&mut receiver);
            assert_eq!(
                request.as_ref().map(|item| item.operation.as_str()),
                expected
            );
        }
    }
}
