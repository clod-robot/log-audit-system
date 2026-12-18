#!/usr/bin/env python3
"""上传部署资产到 192.168.100.21 (jar / 前端zip)。凭据同 ssh_run_21.py。"""
import sys, os
import paramiko

HOST, PORT, USER, PASS = "192.168.100.21", 22, "mao", "MAO5201314sm"

def sudo_mkdir(client, path):
    cmd = client.exec_command("sudo -S bash -c 'mkdir -p %s && chmod -R a+rwx %s'" % (path, path))[1]
    # feed password via the stdin of the same channel approach below
    return path

def main():
    base = os.path.dirname(os.path.abspath(__file__))
    jar = os.path.normpath(os.path.join(base, "..", "backend", "target", "log-audit-system-1.0.0.jar"))
    distzip = os.path.normpath(os.path.join(base, "..", "dist-deploy.zip"))
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(HOST, port=PORT, username=USER, password=PASS, timeout=15, look_for_keys=False, allow_agent=False)
    # sudo 建目录
    for d in ["/opt/log-audit/backend", "/opt/log-audit/fonts", "/tmp"]:
        _, out, err = c.exec_command("echo 'MAO5201314sm' | sudo -S bash -c 'mkdir -p %s && chmod -R a+rwx %s' 2>/dev/null" % (d, d))
        out.channel.recv_exit_status()
    s = c.open_sftp()
    for local, remote in [(jar, "/opt/log-audit/backend/log-audit-system-1.0.0.jar.new"),
                          (distzip, "/tmp/logaudit-dist.zip")]:
        print("uploading", local, "->", remote)
        s.put(local, remote)
        st = s.stat(remote)
        print("  ok", st.st_size, "bytes")
    s.close()
    c.close()
    print("UPLOAD_DONE")

if __name__ == "__main__":
    main()
