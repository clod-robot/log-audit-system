#!/usr/bin/env python3
"""SSH helper: run commands on 192.168.100.21 as mao with sudo support."""
import sys
import paramiko

HOST = "192.168.100.21"
USER = "mao"
PASS = "MAO5201314sm"


def get_client():
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, username=USER, password=PASS, timeout=15,
              look_for_keys=False, allow_agent=False)
    return c


def run(c, cmd, sudo=False, timeout=30):
    """Run a command, with optional sudo (password via stdin)."""
    if sudo:
        full = f"sudo -S -p '' bash -c {shellquote(cmd)}"
        stdin, stdout, stderr = c.exec_command(full, timeout=timeout)
        stdin.write(PASS + "\n")
        stdin.flush()
    else:
        stdin, stdout, stderr = c.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    code = stdout.channel.recv_exit_status()
    return code, out, err


def shellquote(s):
    return "'" + s.replace("'", "'\\''") + "'"


if __name__ == "__main__":
    sudo = False
    args = sys.argv[1:]
    if args and args[0] == "--sudo":
        sudo = True
        args = args[1:]
    cmd = args[0] if args else sys.stdin.read()
    c = get_client()
    code, out, err = run(c, cmd, sudo=sudo)
    if out:
        print(out)
    if err:
        print("[STDERR]", err, file=sys.stderr)
    sys.exit(code)
