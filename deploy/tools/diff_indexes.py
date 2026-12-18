#!/usr/bin/env python3
"""对比 schema.sql 声明的索引与线上实际索引，生成缺失的 ADD INDEX 语句。

用法：python deploy/tools/diff_indexes.py [--apply]
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEPLOY = os.path.dirname(HERE)
ROOT = os.path.dirname(DEPLOY)
SCHEMA = os.path.join(ROOT, "infra", "mysql", "init", "schema.sql")

ENV = dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")
REMOTE_ENV = "/opt/log-audit/backend/audit.env"


def sql_query(stmt):
    script = f"""#!/bin/bash
set -uo pipefail
AENV={REMOTE_ENV}
MPW=$(sudo grep '^MYSQL_PASSWORD=' "$AENV" | cut -d= -f2-)
MUSER=$(sudo grep '^MYSQL_USER=' "$AENV" | cut -d= -f2-)
sudo docker exec -e MYSQL_PWD="$MPW" audit-mysql mysql -u"$MUSER" log_audit -N -e {stmt!r}
"""
    p = os.path.join(DEPLOY, "_idx_q.sh")
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(script)
    r = subprocess.run([sys.executable, os.path.join(DEPLOY, "ssh_helper.py"), "exec", "--cmd-file", p],
                       env=ENV, capture_output=True, text=True, timeout=180)
    return r.stdout.strip()


def parse_schema():
    sql = open(SCHEMA, encoding="utf-8").read()
    tables = re.findall(r'CREATE TABLE IF NOT EXISTS (\w+) \((.*?)\)\s*ENGINE', sql, re.S)
    # 表名 -> [(索引名, 列定义)]
    idx = {}
    for name, body in tables:
        for m in re.finditer(r'(?:UNIQUE KEY|KEY) (idx_\w+|uk_\w+)\s*\(([^)]*)\)', body):
            idx.setdefault(name, []).append((m.group(1), " ".join(m.group(2).split())))
    return idx


def main():
    apply = "--apply" in sys.argv
    want = parse_schema()
    out, missing = [], []
    for t, defs in want.items():
        live_raw = sql_query(f"SHOW INDEX FROM {t}")
        if "ERROR" in live_raw or not live_raw:
            print(f"[skip] {t}: 无表或查询失败")
            continue
        live = set()
        for line in live_raw.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3:
                live.add(parts[2])
        for iname, icols in defs:
            if iname not in live:
                kind = "UNIQUE INDEX" if iname.startswith("uk_") else "INDEX"
                missing.append((t, iname, icols))
                out.append(f"ALTER TABLE {t} ADD {kind} {iname} ({icols});")
                print(f"[MISS] {t}.{iname} ({icols})")
    print(f"\n共缺失 {len(missing)} 个索引")
    if apply and missing:
        script = "#!/bin/bash\nset -uo pipefail\n" + "\n".join(
            f'echo "++ {s}"; ' + "sudo docker exec -e MYSQL_PWD=\"$MPW\" audit-mysql mysql -u\"$MUSER\" log_audit -e \"" + s.rstrip(';') + "\" 2>&1 | grep -v Warning || true"
            for s in out
        ) + """
echo "=== 复核 ==="
"""
        for t in sorted({m[0] for m in missing}):
            script += f'echo -n "{t}: "; sudo docker exec -e MYSQL_PWD="$MPW" audit-mysql mysql -u"$MUSER" log_audit -N -e "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name=\'{t}\' AND index_name LIKE \'idx\\_%\' OR table_name=\'{t}\' AND index_name LIKE \'uk\\_%\';" 2>/dev/null || true\n'
        p = os.path.join(DEPLOY, "_apply_missing_idx.sh")
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write("#!/bin/bash\nset -uo pipefail\nAENV=/opt/log-audit/backend/audit.env\nMPW=$(sudo grep '^MYSQL_PASSWORD=' \"$AENV\" | cut -d= -f2-)\nMUSER=$(sudo grep '^MYSQL_USER=' \"$AENV\" | cut -d= -f2-)\n"
                    + "\n".join(f'sudo docker exec -e MYSQL_PWD="$MPW" audit-mysql mysql -u"$MUSER" log_audit -e "{s.rstrip(chr(59))}" 2>&1 | grep -vi warning || true' for s in out)
                    + "\n")
        print(f"已生成: {p}（脚本内不含明文密码，运行时从 audit.env 读取）")
        r = subprocess.run([sys.executable, os.path.join(DEPLOY, "ssh_helper.py"), "exec", "--cmd-file", p],
                           env=ENV, capture_output=True, text=True, timeout=300)
        print(r.stdout)
        if r.stderr.strip():
            print("[stderr]", r.stderr[:400])
    return 0


if __name__ == "__main__":
    sys.exit(main())
