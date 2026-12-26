#!/usr/bin/env python3
"""SSH/SFTP helper for remote deployment (paramiko based).

凭据只从环境变量或 deploy/.env 读取（deploy/.env 已被 .gitignore 排除）。
主机密钥强制使用固定 known_hosts + RejectPolicy（fail-closed）：known_hosts 缺失、
主机密钥未知或变更时一律抛错，不做自动信任。

NOTE: When calling from Git Bash on Windows, set env to avoid MSYS path mangling:
  MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' python ssh_helper.py ...
"""
import sys, os, argparse, json
import paramiko

_DEPLOY_DIR = os.path.dirname(os.path.abspath(__file__))
_ENV_FILE = os.path.join(_DEPLOY_DIR, ".env")
_ENV_CACHE = None


# Normalize accidental Git-Bash-mangled remote paths like
# C:/software/.../PortableGit/opt/... back to /opt/...
def normalize_remote(p):
    marker = "/PortableGit"
    if marker in p and not p.startswith(marker):
        idx = p.find(marker)
        return p[idx:]
    return p


def _load_deploy_env():
    """凭据只从环境变量或 deploy/.env 读取；该文件已被 .gitignore 排除。"""
    global _ENV_CACHE
    if _ENV_CACHE is not None:
        return _ENV_CACHE
    values = {}
    if os.path.isfile(_ENV_FILE):
        with open(_ENV_FILE, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                values[k.strip()] = v.strip().strip('"').strip("'")
    _ENV_CACHE = values
    return values


def get_setting(name, default=""):
    """环境变量优先，其次 deploy/.env，最后默认值。"""
    val = os.environ.get(name)
    if val is not None and val != "":
        return val
    return _load_deploy_env().get(name, default)


def _required(name):
    val = get_setting(name)
    if not val:
        raise SystemExit(
            "部署凭据缺失：请设置环境变量 %s（或写入 deploy/.env，参见 deploy/SECRETS.md）" % name
        )
    return val


def known_hosts_path():
    """固定 known_hosts 路径：DEPLOY_KNOWN_HOSTS 可覆盖，默认 ~/.ssh/known_hosts。"""
    return os.path.expanduser(get_setting("DEPLOY_KNOWN_HOSTS", "~/.ssh/known_hosts"))


def connect(host=None, user=None, password=None, timeout=15, port=None, known_hosts=None):
    """建立 SSH 连接：固定 known_hosts + RejectPolicy，主机密钥未知/变更直接失败。"""
    host = host or _required("DEPLOY_HOST")
    user = user or _required("DEPLOY_USER")
    password = password if password is not None else _required("DEPLOY_SSH_PASSWORD")
    port = int(port or get_setting("DEPLOY_SSH_PORT", "22") or "22")
    kh = os.path.expanduser(known_hosts) if known_hosts else known_hosts_path()
    if not kh or not os.path.isfile(kh):
        raise SystemExit(
            "known_hosts 文件不存在：%s（请先按 deploy/SECRETS.md 初始化并校验主机指纹）" % kh
        )

    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        c.load_host_keys(kh)
    except Exception as e:  # noqa: BLE001
        c.close()
        raise SystemExit("加载 known_hosts 失败：%s（%s）" % (kh, type(e).__name__))

    try:
        c.connect(host, port=port, username=user, password=password,
                  timeout=timeout, allow_agent=False, look_for_keys=False)
    except Exception as e:  # noqa: BLE001
        c.close()
        # 异常信息脱敏：绝不回显密码
        msg = str(e)
        if password:
            msg = msg.replace(password, "***")
        raise SystemExit(
            "SSH 连接失败（主机密钥必须已存在于 %s 且匹配）：%s: %s"
            % (kh, type(e).__name__, msg)
        )
    return c


def run(c, cmd, timeout=120):
    stdin, stdout, stderr = c.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    rc = stdout.channel.recv_exit_status()
    return rc, out, err


def _sudo_password():
    pwd = (get_setting("DEPLOY_SUDO_PASSWORD") or get_setting("DEPLOY_ROOT_PASSWORD")
           or get_setting("DEPLOY_SSH_PASSWORD"))
    if not pwd:
        raise SystemExit(
            "部署凭据缺失：请设置环境变量 DEPLOY_ROOT_PASSWORD/DEPLOY_SSH_PASSWORD（或写入 deploy/.env）"
        )
    return pwd


def _shell_quote(s):
    """POSIX shell 单引号转义（保留换行，避免 json.dumps 把 \\n 变成字面量）。"""
    return "'" + s.replace("'", "'\\''") + "'"


def sudo_run(c, cmd, password=None, timeout=180):
    """Run command via sudo -S, feeding password on stdin (never via command line)."""
    pwd = password if password is not None else _sudo_password()
    full = "sudo -S -p '' bash -c " + _shell_quote(cmd)
    stdin, stdout, stderr = c.exec_command(full, timeout=timeout)
    stdin.write(pwd + "\n")
    stdin.flush()
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    rc = stdout.channel.recv_exit_status()
    if pwd:
        out = out.replace(pwd, "***")
        err = err.replace(pwd, "***")
    return rc, out, err


def sftp(c):
    return c.open_sftp()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["probe", "exec", "sudo", "put", "putfile", "putdir", "get", "mkdir"])
    ap.add_argument("--cmd", default="")
    ap.add_argument("--cmd-file", default="", help="read remote command from local file")
    ap.add_argument("--local", default="")
    ap.add_argument("--remote", default="")
    ap.add_argument("--root", action="store_true", help="connect directly as root")
    ap.add_argument("--timeout", type=int, default=180, help="command timeout seconds")
    args = ap.parse_args()

    if args.cmd_file:
        with open(args.cmd_file, "r", encoding="utf-8") as f:
            args.cmd = f.read()
    if args.action in ("put", "putdir", "get", "mkdir"):
        args.remote = normalize_remote(args.remote)
    host = _required("DEPLOY_HOST")
    user = "root" if args.root else _required("DEPLOY_USER")
    pwd = _required("DEPLOY_ROOT_PASSWORD") if args.root else _required("DEPLOY_SSH_PASSWORD")
    c = connect(host=host, user=user, password=pwd)
    try:
        if args.action == "probe":
            cmds = [
                "echo '=== OS ==='; cat /etc/os-release | head -5",
                "echo '=== ARCH ==='; uname -m; uname -r",
                "echo '=== WHOAMI ==='; whoami; id",
                "echo '=== CPU/MEM ==='; nproc; free -h",
                "echo '=== DISK ==='; df -h / /home 2>/dev/null",
                "echo '=== DOCKER ==='; docker --version 2>&1; docker compose version 2>&1; systemctl is-active docker 2>&1",
                "echo '=== SUDO ==='; sudo -n true 2>&1 && echo 'NOPASSWD SUDO OK' || echo 'SUDO NEEDS PASSWORD'",
                "echo '=== PORTS ==='; ss -tlnp 2>/dev/null | head -30 || netstat -tlnp 2>/dev/null | head -30",
                "echo '=== NET ==='; ip -brief addr 2>/dev/null || hostname -I",
                "echo '=== TOOLS ==='; for t in curl wget vim git unzip tar python3 java; do printf '%s: ' $t; command -v $t || echo MISSING; done",
            ]
            for cmd in cmds:
                rc, out, err = run(c, cmd)
                print(out.strip())
                if err.strip():
                    print("[stderr]", err.strip())
                print()
        elif args.action == "exec":
            rc, out, err = run(c, args.cmd, timeout=args.timeout)
            print(out, end="")
            if err.strip():
                print("[stderr]", err.strip(), file=sys.stderr)
            sys.exit(rc)
        elif args.action == "sudo":
            rc, out, err = sudo_run(c, args.cmd, timeout=args.timeout)
            print(out, end="")
            if err.strip():
                print("[stderr]", err.strip(), file=sys.stderr)
            sys.exit(rc)
        elif args.action == "mkdir":
            rc, out, err = sudo_run(c, "mkdir -p " + _shell_quote(args.remote) + " && chmod -R a+rwx " + _shell_quote(args.remote))
            print(out, err)
            sys.exit(rc)
        elif args.action == "putfile":
            # 走 exec 通道分块传输，规避部分环境下 SFTP 写权限异常
            import base64
            raw = open(args.local, "rb").read()
            b64 = base64.b64encode(raw).decode("ascii")
            tmp = args.remote + ".b64"
            step = 60000
            for i in range(0, len(b64), step):
                chunk = b64[i:i + step]
                op = ">" if i == 0 else ">>"
                rc, out, err = run(c, "printf '%%s' '%s' %s %s" % (chunk, op, tmp), timeout=120)
                if rc != 0:
                    print("putfile chunk failed:", err[:300])
                    sys.exit(rc)
            rc, out, err = run(c, "base64 -d %s > %s && rm -f %s && stat -c '%%s' %s" % (tmp, args.remote, tmp, args.remote), timeout=120)
            if rc != 0:
                print("putfile decode failed:", err[:300])
                sys.exit(rc)
            print("uploaded via exec", args.local, "->", args.remote, out.strip())
        elif args.action == "put":
            s = sftp(c)
            s.put(args.local, args.remote)
            s.stat(args.remote)
            s.close()
            print("uploaded", args.local, "->", args.remote)
        elif args.action == "putdir":
            # 递归上传本地目录到远程目录
            s = sftp(c)
            local_root = args.local.rstrip("/\\")
            remote_root = args.remote.rstrip("/")
            def mkdir_p(path):
                parts = path.strip("/").split("/")
                cur = ""
                for p in parts:
                    cur += "/" + p
                    try:
                        s.stat(cur)
                    except IOError:
                        s.mkdir(cur)
            mkdir_p(remote_root)
            count = 0
            for dirpath, dirnames, filenames in os.walk(local_root):
                rel = os.path.relpath(dirpath, local_root)
                rdir = remote_root if rel == "." else remote_root + "/" + rel.replace("\\", "/")
                mkdir_p(rdir)
                for fn in filenames:
                    lp = os.path.join(dirpath, fn)
                    rp = rdir + "/" + fn
                    s.put(lp, rp)
                    count += 1
            s.close()
            print("uploaded dir", local_root, "->", remote_root, "files:", count)
        elif args.action == "get":
            s = sftp(c)
            s.get(args.remote, args.local)
            s.close()
            print("downloaded", args.remote, "->", args.local)
    finally:
        c.close()


if __name__ == "__main__":
    main()
