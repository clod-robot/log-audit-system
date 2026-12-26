#!/usr/bin/env python3
"""上传部署资产到部署主机 (jar / 前端zip)。

凭据统一复用 ssh_helper：环境变量 DEPLOY_HOST / DEPLOY_USER / DEPLOY_SSH_PASSWORD /
DEPLOY_ROOT_PASSWORD 或 deploy/.env；主机密钥强制校验固定 known_hosts（RejectPolicy）。
"""
import sys, os, shlex
import ssh_helper


def sudo_mkdir(client, path):
    """通过 sudo -S 在远端建目录，密码经 stdin 传入，不出现在命令行/日志。"""
    pwd = (ssh_helper.get_setting("DEPLOY_SUDO_PASSWORD")
           or ssh_helper.get_setting("DEPLOY_ROOT_PASSWORD")
           or ssh_helper.get_setting("DEPLOY_SSH_PASSWORD"))
    if not pwd:
        raise SystemExit(
            "部署凭据缺失：请设置环境变量 DEPLOY_ROOT_PASSWORD（或 DEPLOY_SSH_PASSWORD）"
        )
    inner = "mkdir -p %s && chmod -R a+rwx %s" % (shlex.quote(path), shlex.quote(path))
    cmd = "sudo -S -p '' bash -c " + shlex.quote(inner)
    stdin, stdout, stderr = client.exec_command(cmd, timeout=60)
    stdin.write(pwd + "\n")
    stdin.flush()
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    rc = stdout.channel.recv_exit_status()
    if rc != 0:
        msg = (err or out).replace(pwd, "***")
        raise SystemExit("创建远端目录失败: %s rc=%s %s" % (path, rc, msg.strip()[:200]))
    return path


def main():
    base = os.path.dirname(os.path.abspath(__file__))
    jar = os.path.normpath(os.path.join(base, "..", "backend", "target", "log-audit-system-1.0.0.jar"))
    distzip = os.path.normpath(os.path.join(base, "..", "dist-deploy.zip"))
    host = ssh_helper._required("DEPLOY_HOST")
    user = ssh_helper._required("DEPLOY_USER")
    pwd = ssh_helper._required("DEPLOY_SSH_PASSWORD")
    port = int(ssh_helper.get_setting("DEPLOY_SSH_PORT", "22") or "22")
    c = ssh_helper.connect(host=host, user=user, password=pwd, port=port)
    try:
        # sudo 建目录
        for d in ["/opt/log-audit/backend", "/opt/log-audit/fonts", "/tmp"]:
            sudo_mkdir(c, d)
        s = c.open_sftp()
        try:
            for local, remote in [(jar, "/opt/log-audit/backend/log-audit-system-1.0.0.jar.new"),
                                  (distzip, "/tmp/logaudit-dist.zip")]:
                if not os.path.isfile(local):
                    raise SystemExit("本地文件不存在: %s" % local)
                print("uploading", local, "->", remote)
                s.put(local, remote)
                st = s.stat(remote)
                print("  ok", st.st_size, "bytes")
        finally:
            s.close()
    finally:
        c.close()
    print("UPLOAD_DONE")


if __name__ == "__main__":
    main()
