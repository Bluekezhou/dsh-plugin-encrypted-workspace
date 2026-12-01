#!/usr/bin/env bash
# Real-FUSE probe for gocryptfs-gate. Usage: probe.sh /path/to/gocryptfs-gate
set -u
GATE=${1:?gate binary}
T=$(mktemp -d /var/tmp/gate-probe.XXXXXX)
trap 'fusermount3 -u "$T/work" 2>/dev/null; kill $GP 2>/dev/null; kill $ROOT 2>/dev/null; rm -rf "$T"' EXIT
mkdir -m 700 "$T/cipher" "$T/work"
printf 'pw-probe\n' > "$T/pw"
"$GATE" -q -init -passfile "$T/pw" -scryptn 10 "$T/cipher" >/dev/null
fail=0
check() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1 (want $2 got $3)"; fail=1; fi; }

# Registered root: a long-lived shell reading commands from a FIFO.
mkfifo "$T/cmd"
( exec bash -c "while read -r line; do eval \"\$line\"; done" < "$T/cmd" ) &
ROOT=$!
exec 7>"$T/cmd"
sleep 0.3
"$GATE" -fg -q -passfile "$T/pw" -gate-sock "$T/gate.sock" -gate-allow "$ROOT" "$T/cipher" "$T/work" 7>&- &
GP=$!
for _ in $(seq 50); do mountpoint -q "$T/work" && break; sleep 0.1; done
check "mounted" 0 "$(mountpoint -q "$T/work"; echo $?)"

run_root() { rm -f "$T/out"; echo "{ $1 ; } > '$T/out' 2>&1; echo \$? >> '$T/out'" >&7; for _ in $(seq 50); do [ -s "$T/out" ] && break; sleep 0.1; done; sleep 0.1; tail -n1 "$T/out"; }

check "root writes"             0 "$(run_root "echo secret > '$T/work/s.txt'")"
check "child of root reads"     0 "$(run_root "bash -c 'cat $T/work/s.txt >/dev/null'")"
cat > "$T/thread.py" <<PY
import threading, sys
r = []
t = threading.Thread(target=lambda: r.append(open("$T/work/s.txt").read()))
t.start(); t.join()
sys.exit(0 if r == ["secret\\n"] else 1)
PY
check "threaded child reads"    0 "$(run_root "python3 '$T/thread.py'")"
check "outsider cat denied"     1 "$(cat "$T/work/s.txt" >/dev/null 2>&1; echo $?)"
check "outsider ls denied"      2 "$(ls "$T/work" >/dev/null 2>&1; echo $?)"
check "outsider stat root ok"   0 "$(stat "$T/work" >/dev/null 2>&1; echo $?)"
check "outsider write denied"   1 "$(sh -c "echo x > '$T/work/n.txt'" 2>/dev/null; echo $?)"
check "outsider cd denied"      1 "$(sh -c "cd '$T/work'" 2>/dev/null; echo $?)"

# Reparented member: daemonized grandchild that waits, then reads after its parent exited.
run_root "bash -c \"setsid bash -c 'sleep 1; cat $T/work/s.txt > $T/daemon.out 2>&1; echo \\\$? >> $T/daemon.out' >/dev/null 2>&1 &\"" >/dev/null
sleep 2
check "reparented, unseen daemon denied (documented limit)" 1 "$(tail -n1 "$T/daemon.out")"
run_root "bash -c \"setsid bash -c 'ls $T/work >/dev/null; sleep 1; cat $T/work/s.txt > $T/daemon2.out 2>&1; echo \\\$? >> $T/daemon2.out' >/dev/null 2>&1 & sleep 0.5\"" >/dev/null
sleep 2
check "reparented, seen daemon keeps access" 0 "$(tail -n1 "$T/daemon2.out")"

# /proc/<pid>/root and /proc/<pid>/cwd do not bypass a gate on the same mount.
run_root "cd '$T/work'" >/dev/null
check "outsider via /proc/root/cwd denied" 1 "$(cat "/proc/$ROOT/cwd/s.txt" >/dev/null 2>&1; echo $?)"
run_root "cd /" >/dev/null

sock() { python3 - "$T/gate.sock" "$1" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n")
print(s.makefile().readline().strip())
PY
}
check "wrong password rejected" '{"ok":false,"error":"INVALID_PASSWORD"}' "$(sock "{\"op\":\"allow\",\"pid\":$$,\"password\":\"nope\"}")"
check "outsider still denied"   1 "$(cat "$T/work/s.txt" >/dev/null 2>&1; echo $?)"
check "grant with password"     '{"ok":true}' "$(sock "{\"op\":\"allow\",\"pid\":$$,\"password\":\"pw-probe\"}")"
check "granted shell reads"     0 "$(cat "$T/work/s.txt" >/dev/null 2>&1; echo $?)"
check "revoke"                  '{"ok":true}' "$(sock "{\"op\":\"revoke\",\"pid\":$$}")"
check "revoked shell denied"    1 "$(cat "$T/work/s.txt" >/dev/null 2>&1; echo $?)"
check "check op"                '{"ok":true,"allowed":true}' "$(sock "{\"op\":\"check\",\"pid\":$ROOT}")"

# Root exit drops access for its members.
exec 7>&-
for _ in $(seq 30); do kill -0 $ROOT 2>/dev/null || break; sleep 0.1; done
sleep 6
check "dead root pruned" '{"ok":true}' "$(sock '{"op":"list"}')"

fusermount3 -u "$T/work"; for _ in $(seq 30); do kill -0 $GP 2>/dev/null || break; sleep 0.1; done
check "unmount by outsider ok" 32 "$(mountpoint -q "$T/work"; echo $?)"
exit $fail
