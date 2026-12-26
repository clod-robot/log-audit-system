#!/usr/bin/env python3
"""SSH helper: run commands on the deploy host (default 192.168.100.21) with sudo support.

凭据从环境变量 DEPLOY_HOST / DEPLOY_USER / DEPLOY_SSH_PASSWORD / DEPLOY_ROOT_PASSWORD
（或 deploy/.env，已被 .gitignore 排除）读取；缺失时报错退出，不打印敏感值。
主机密钥强制校验固定 known_hosts（RejectPolicy，fail-closed）。
"""
import sys
import ssh_helper


def get_client():
    host = ssh_helper._required("DEPLOY_HOST")
    user = ssh_helper._required("DEPLOY_USER")
    pwd = ssh_helper._required("DEPLOY_SSH_PASSWORD")
    return ssh_helper.connect(host=host, user=user, password=pwd)


def sudo_password():
    pwd = (ssh_helper.get_setting("DEPLOY_SUDO_PASSWORD")
           or ssh_helper.get_setting("DEPLOY_ROOT_PASSWORD")
           or ssh_helper.get_setting("DEPLOY_SSH_PASSWORD"))
    if not pwd:
        raise SystemExit(
            "部署凭据缺失：请设置环境变量 DEPLOY_ROOT_PASSWORD（或 DEPLOY_SSH_PASSWORD）"
        )
    return pwd


def run(c, cmd, sudo=False, timeout=30):
    """Run a command, with optional sudo (password via stdin, never argv)."""
    if sudo:
        full = f"sudo -S -p '' bash -c {shellquote(cmd)}"
        stdin, stdout, stderr = c.exec_command(full, timeout=timeout)
        pwd = sudo_password()
        stdin.write(pwd + "\n")
        stdin.flush()
    else:
        stdin, stdout, stderr = c.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    code = stdout.channel.recv_exit_status()
    if sudo and pwd:
        out = out.replace(pwd, "***")
        err = err.replace(pwd, "***")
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
    try:
        code, out, err = run(c, cmd, sudo=sudo)
    finally:
        c.close()
    if out:
        print(out)
    if err:
        print("[STDERR]", err, file=sys.stderr)
    sys.exit(code)
