#!/bin/sh
# Start a disposable OpenSSH fixture, broker and network-isolated caller.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/agent-ssh-smoke.XXXXXXXX")
broker=
cleanup() {
    if [ -n "$broker" ]; then docker stop --time 2 "$broker" >/dev/null 2>&1 || true; fi
    rm -r -- "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

image=rust:1.94-alpine
broker=$(docker run --pull never --rm -d --mount type=volume,target=/exchange "$image" sleep 300)
docker exec "$broker" mkdir -m 700 -p /fixture/build
docker cp "$root/Cargo.toml" "$broker:/fixture/build/Cargo.toml"
docker cp "$root/Cargo.lock" "$broker:/fixture/build/Cargo.lock"
docker cp "$root/src" "$broker:/fixture/build/src"
docker exec -i "$broker" sh -eu <<'CONTAINER'
apk add --no-cache openssh musl-dev >/dev/null
cd /fixture/build
cargo test --locked
cargo build --locked --release
install -m 755 target/release/agent-ssh /usr/local/bin/agent-ssh
mkdir /exchange/tool
cp /usr/local/bin/agent-ssh /exchange/tool/
mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N '' -f /fixture/host
ssh-keygen -q -t ed25519 -N '' -f /fixture/client
adduser -D -s /bin/sh inspection
printf 'inspection:%s\n' "$(head -c 36 /dev/urandom | base64)" | chpasswd
install -d -m 700 -o inspection -g inspection /home/inspection/.ssh
install -m 600 -o inspection -g inspection /fixture/client.pub /home/inspection/.ssh/authorized_keys
{ printf '[127.0.0.1]:2222 '; cat /fixture/host.pub; } > /fixture/known_hosts
cat > /fixture/sshd.conf <<'SSHD'
Port 2222
ListenAddress 127.0.0.1
HostKey /fixture/host
PidFile /fixture/sshd.pid
AuthorizedKeysFile .ssh/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers inspection
SSHD
/usr/sbin/sshd -f /fixture/sshd.conf -E /fixture/sshd.log
cat > /fixture/ssh.conf <<'SSH'
Host fixture
    HostName 127.0.0.1
    Port 2222
    User inspection
    IdentityFile /fixture/client
    IdentitiesOnly yes
    UserKnownHostsFile /fixture/known_hosts
SSH
# Alpine has no systemd. Assert the exact command shape over real SSH.
test ! -e /usr/bin/systemctl
cat > /usr/bin/systemctl <<'SYSTEMCTL'
#!/bin/sh
[ "$#" -eq 5 ] && [ "$1" = show ] && [ "$2" = --no-pager ] &&
    [ "$3" = --property=ActiveState,SubState ] && [ "$4" = -- ] &&
    [ "$5" = sample.service ] || exit 64
printf '%s\n' 'ActiveState=active' 'SubState=running'
SYSTEMCTL
chmod 755 /usr/bin/systemctl
mkfifo /fixture/control
CONTAINER

docker exec -d "$broker" sh -ec '
    exec 3<>/fixture/control
    exec agent-ssh serve --host fixture --run-dir /exchange/grant --audit /fixture/audit.jsonl \
        --allow load,service.status --ttl 60 --service sample.service \
        --ssh-config /fixture/ssh.conf <&3 2>/fixture/broker.log
'
ready=0
for attempt in 1 2 3 4 5; do
    if docker exec "$broker" test -S /exchange/grant/agent.sock; then ready=1; break; fi
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    docker exec "$broker" cat /fixture/broker.log >&2
    exit 1
fi

call() {
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --volumes-from "$broker:ro" "$image" /exchange/tool/agent-ssh call "$1" "$2"
}
call /exchange/grant/agent.sock load > "$scratch/load.json" || { cat "$scratch/load.json"; exit 1; }
call /exchange/grant/agent.sock service.status > "$scratch/service.json" || { cat "$scratch/service.json"; exit 1; }
deny() {
    result=0
    call "$1" "$2" > "$3" || result=$?
    test "$result" -eq 1
}
deny /exchange/grant/agent.sock service.restart "$scratch/unknown.json"
deny /exchange/grant/agent.sock disk "$scratch/not-granted.json"

ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$broker")
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --volumes-from "$broker:ro" "$image" sh -ec '
    test -z "${SSH_AUTH_SOCK:-}"
    test ! -e /fixture/client
    test ! -e /fixture/audit.jsonl
    test ! -e /var/run/docker.sock
    command -v nc >/dev/null
    test "$(ip route | wc -l)" -eq 0
    if nc -w 2 "$1" 2222 </dev/null; then exit 1; fi
' sh "$ip"

docker exec "$broker" sh -ec 'printf "revoke\n" >/fixture/control'
revoked=0
for attempt in 1 2 3 4 5; do
    if docker exec "$broker" grep -q 'Grant revoked' /fixture/broker.log; then revoked=1; break; fi
    sleep 1
done
test "$revoked" -eq 1
deny /exchange/grant/agent.sock load "$scratch/revoked.json"

docker exec -d "$broker" sh -ec '
    exec agent-ssh serve --host fixture --run-dir /exchange/short --audit /fixture/expiry.jsonl \
        --allow load --ttl 1 --ssh-config /fixture/ssh.conf 2>/fixture/expiry.log
'
sleep 2
deny /exchange/short/agent.sock load "$scratch/expired.json"
docker exec "$broker" cat /fixture/audit.jsonl /fixture/expiry.jsonl > "$scratch/audit.jsonl"
python3 - "$scratch" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
def read(name):
    return json.loads((root / f"{name}.json").read_text())

assert read("load")["decision"] == "ok"
assert "load average" in read("load")["result"]["stdout"]
assert "ActiveState=active" in read("service")["result"]["stdout"]
for name, reason in [
    ("unknown", "unknown_operation"), ("not-granted", "not_granted"),
    ("revoked", "revoked"), ("expired", "expired"),
]:
    assert read(name) == {"decision": "denied", "reason": reason}
events = [json.loads(line) for line in (root / "audit.jsonl").read_text().splitlines()]
assert [event["operation"] for event in events if event["event"] == "request_allowed"] == [
    "load", "service.status"
]
assert {event["reason"] for event in events if event["event"] == "request_denied"} == {
    "unknown_operation", "not_granted", "revoked", "expired"
}
assert all("stdout" not in event and "stderr" not in event for event in events)
print("Linux smoke passed: real SSH, isolated caller, denials, expiry, revocation, and audit.")
PY
