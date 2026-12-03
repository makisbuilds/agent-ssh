mod broker;
mod ssh;

use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

const USAGE: &str = "Agent SSH — grant-scoped SSH inspection
Usage:
  agent-ssh serve --host ALIAS --run-dir DIR --audit FILE --allow LIST
                  [--ttl SECONDS] [--service UNIT.service] [--ssh-config FILE]
  agent-ssh call SOCKET OPERATION

Operations: load, disk, service.status
While serving, type revoke to deny subsequent calls, or quit to stop.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Load,
    Disk,
    ServiceStatus,
}

impl Operation {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "load" => Some(Self::Load),
            "disk" => Some(Self::Disk),
            "service.status" => Some(Self::ServiceStatus),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Load => "load",
            Self::Disk => "disk",
            Self::ServiceStatus => "service.status",
        }
    }
}

struct Grant {
    host: String,
    run_dir: PathBuf,
    audit: PathBuf,
    allow: Vec<Operation>,
    ttl: Duration,
    service: Option<String>,
    ssh_config: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    operation: String,
}

#[derive(Serialize)]
struct Response {
    decision: &'static str,
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<ssh::Outcome>,
}

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            eprintln!("agent-ssh: {error}");
            ExitCode::from(3)
        }
    }
}

fn run(args: Vec<String>) -> Result<u8, Box<dyn std::error::Error>> {
    match args.as_slice() {
        [] | [_] if args.is_empty() || args[0] == "--help" || args[0] == "-h" => {
            println!("{USAGE}");
            Ok(0)
        }
        [subcommand, socket, operation] if subcommand == "call" => call(socket, operation),
        [subcommand, ..] if subcommand == "serve" => {
            broker::serve(parse_grant(&args[1..])?)?;
            Ok(0)
        }
        _ => Err(USAGE.into()),
    }
}

fn parse_grant(args: &[String]) -> Result<Grant, Box<dyn std::error::Error>> {
    let mut options = std::collections::BTreeMap::new();
    let mut pairs = args.chunks_exact(2);
    for pair in &mut pairs {
        let flag = pair[0].as_str();
        if !matches!(
            flag,
            "--host" | "--run-dir" | "--audit" | "--allow" | "--ttl" | "--service" | "--ssh-config"
        ) || options.insert(flag, pair[1].as_str()).is_some()
        {
            return Err(format!("unexpected or duplicate option: {flag}").into());
        }
    }
    if !pairs.remainder().is_empty() {
        return Err("every serve option needs a value".into());
    }
    let required = |option| {
        options
            .get(option)
            .copied()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("missing {option}"))
    };

    let host = required("--host")?;
    if !valid_identifier(host, false) {
        return Err(
            "host must be an SSH alias using letters, digits, dots, underscores or hyphens".into(),
        );
    }
    let mut allow = Vec::new();
    for name in required("--allow")?.split(',') {
        let operation = Operation::parse(name).ok_or("unknown operation in grant")?;
        if allow.contains(&operation) {
            return Err("duplicate operation in grant".into());
        }
        allow.push(operation);
    }
    let service = options.get("--service").copied();
    if service.is_some_and(|value| !valid_identifier(value, true) || !value.ends_with(".service")) {
        return Err("service must be a simple systemd unit ending in .service".into());
    }
    if allow.contains(&Operation::ServiceStatus) != service.is_some() {
        return Err("grant service.status and supply --service together".into());
    }
    let ttl = options.get("--ttl").copied().unwrap_or("900").parse()?;
    if !(1..=3600).contains(&ttl) {
        return Err("TTL must be between 1 and 3600 seconds".into());
    }
    let run_dir = new_location(required("--run-dir")?)?;
    let audit = new_location(required("--audit")?)?;
    if audit == run_dir || audit.starts_with(&run_dir) {
        return Err("keep the audit file outside the socket directory".into());
    }
    let ssh_config = options
        .get("--ssh-config")
        .map(fs::canonicalize)
        .transpose()?;
    if ssh_config.as_ref().is_some_and(|path| !path.is_file()) {
        return Err("SSH config must be a file".into());
    }
    Ok(Grant {
        host: host.to_owned(),
        run_dir,
        audit,
        allow,
        ttl: Duration::from_secs(ttl),
        service: service.map(str::to_owned),
        ssh_config,
    })
}

fn valid_identifier(value: &str, unit: bool) -> bool {
    value.len() <= 128
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value.bytes().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'_' | b'-') || (unit && ch == b'@')
        })
}

fn new_location(value: &str) -> io::Result<PathBuf> {
    let absolute = env::current_dir()?.join(value);
    let name = absolute
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected a named path"))?;
    Ok(fs::canonicalize(absolute.parent().expect("absolute path"))?.join(name))
}

fn call(socket: &str, operation: &str) -> Result<u8, Box<dyn std::error::Error>> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    serde_json::to_writer(
        &mut stream,
        &Request {
            operation: operation.to_owned(),
        },
    )?;
    stream.write_all(b"\n")?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut payload = Vec::new();
    stream.take(128 * 1024).read_to_end(&mut payload)?;
    // A local client can print captured output while callers inspect the JSON.
    let response: serde_json::Value = serde_json::from_slice(&payload)?;
    println!("{response}");
    Ok(match response["decision"].as_str() {
        Some("ok") => 0,
        Some("denied") => 1,
        Some("ssh_error") => 2,
        _ => 3,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_simple_operator_identifiers_are_accepted() {
        assert!(valid_identifier("staging-api", false));
        assert!(valid_identifier("app@north.service", true));
        for input in [
            "",
            "-oOption",
            "user@server",
            "bad host",
            "service;other",
            "a\nb",
        ] {
            assert!(!valid_identifier(input, false));
        }
        assert!(!valid_identifier("app.service/extra", true));
    }
}
