#!/usr/bin/env python3
"""线上库软删除策略迁移（幂等）：

对 11 张删除令牌表：
  1. deleted TINYINT -> BIGINT NOT NULL DEFAULT 0
  2. 存量软删行 deleted=1 -> deleted=id（令牌化）
  3. 唯一键 (uk_cols) -> (uk_cols, deleted)
重复执行自动跳过已完成项。
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEPLOY = os.path.dirname(HERE)
ENV = dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")

TABLES = {
    "security_rule": ("uk_rule_code", "rule_code"),
    "sys_user": ("uk_username", "username"),
    "sys_role": ("uk_role_code", "role_code"),
    "sys_dept": ("uk_dept_code", "dept_code"),
    "security_scenario": ("uk_scenario_code", "scenario_code"),
    "compliance_standard": ("uk_standard_code", "standard_code"),
    "compliance_check": ("uk_check_code", "check_code"),
    "report_template": ("uk_template_code", "template_code"),
    "collect_agent": ("uk_agent_id", "agent_id"),
    "cloud_resource": ("uk_account_region_instance", "cloud_account_id, region, instance_id"),
    "cluster_node": ("uk_node_code", "node_code"),
}


def q(stmt):
    script = f"""#!/bin/bash
set -uo pipefail
AENV=/opt/log-audit/backend/audit.env
MPW=$(sudo grep '^MYSQL_PASSWORD=' "$AENV" | cut -d= -f2-)
MUSER=$(sudo grep '^MYSQL_USER=' "$AENV" | cut -d= -f2-)
sudo docker exec -e MYSQL_PWD="$MPW" audit-mysql mysql -u"$MUSER" log_audit -N -e {stmt!r} 2>&1
"""
    p = os.path.join(DEPLOY, "_mig_q.sh")
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(script)
    r = subprocess.run([sys.executable, os.path.join(DEPLOY, "ssh_helper.py"), "exec", "--cmd-file", p],
                       env=ENV, capture_output=True, text=True, timeout=180)
    return r.stdout.strip() + r.stderr.strip()


def column_type(t):
    out = q(f"SELECT DATA_TYPE FROM information_schema.columns WHERE table_schema=DATABASE() "
            f"AND table_name='{t}' AND column_name='deleted'")
    return out.strip().split("\t")[-1] if out else "?"


def uk_cols(t, uk):
    """返回线上 uk 索引的列序（逗号分隔，按 SEQ_IN_INDEX 排序）"""
    out = q(f"SELECT COLUMN_NAME FROM information_schema.statistics WHERE table_schema=DATABASE() "
            f"AND table_name='{t}' AND index_name='{uk}' ORDER BY SEQ_IN_INDEX")
    cols = [l.split("\t")[-1].strip() for l in out.splitlines() if l.strip()]
    return ", ".join(cols)


def run_alter(stmt):
    out = q(stmt)
    if "ERROR" in out:
        print(f"    [ERROR] {out[:200]}")
        return False
    return True


def main():
    script_lines = []
    for t, (uk, cols) in TABLES.items():
        steps = []
        ctype = column_type(t)
        if ctype != "bigint":
            steps.append(f"ALTER TABLE {t} MODIFY deleted BIGINT NOT NULL DEFAULT 0;")
        # 令牌化存量软删行（在 TINYINT→BIGINT 之后执行；deleted=1 只有令牌化前才有意义）
        if ctype in ("tinyint", "bigint") and ctype != "?":
            pass  # 下面统一在 MODIFY 后跑 UPDATE，幂等：deleted=1 只在未令牌化时存在
        cur_uk = uk_cols(t, uk)
        if cur_uk and "deleted" not in cur_uk:
            steps.append(f"ALTER TABLE {t} DROP INDEX {uk};")
            steps.append(f"ALTER TABLE {t} ADD UNIQUE INDEX {uk} ({cols}, deleted);")
        if not steps:
            print(f"[OK] {t}: 无需迁移 (type={ctype}, uk={cur_uk})")
            continue
        print(f"[MIG] {t}: type={ctype} uk=({cur_uk}) -> {len(steps)} 步")
        script_lines.append(f'echo "--- {t} ---"')
        # 顺序必须是：MODIFY 列类型 → 令牌化存量软删行 → 换唯一键
        ordered = []
        for s in steps:
            if "MODIFY" in s:
                ordered.append(s)
        ordered.append(f'UPDATE {t} SET deleted = id WHERE deleted = 1;')  # 幂等：令牌化后不再有 deleted=1
        for s in steps:
            if "MODIFY" not in s:
                ordered.append(s)
        for s in ordered:
            if s.startswith("ALTER"):
                script_lines.append(f'echo "  ++ {s}"')
                script_lines.append(f'sudo docker exec -e MYSQL_PWD="$MPW" audit-mysql mysql -u"$MUSER" log_audit '
                                    f'-e "{s.rstrip(chr(59))}" 2>&1 | grep -vi warning || true')
            else:
                script_lines.append(f'echo -n "  令牌化 {t}: "; '
                                    f'sudo docker exec -e MYSQL_PWD="$MPW" audit-mysql mysql -u"$MUSER" log_audit -N -e '
                                    f'"{s.rstrip(chr(59))}; SELECT ROW_COUNT();" 2>&1 | tail -1')

    if not script_lines:
        print("全部表已是目标状态")
        return 0
    script = ("#!/bin/bash\nset -uo pipefail\n"
              "AENV=/opt/log-audit/backend/audit.env\n"
              'MPW=$(sudo grep \'^MYSQL_PASSWORD=\' "$AENV" | cut -d= -f2-)\n'
              'MUSER=$(sudo grep \'^MYSQL_USER=\' "$AENV" | cut -d= -f2-)\n'
              + "\n".join(script_lines) + "\n")
    p = os.path.join(DEPLOY, "_migrate_softdel.sh")
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(script)
    print(f"\n执行迁移脚本 {p} ...")
    r = subprocess.run([sys.executable, os.path.join(DEPLOY, "ssh_helper.py"), "exec", "--cmd-file", p],
                       env=ENV, capture_output=True, text=True, timeout=300)
    print(r.stdout)
    if r.stderr.strip():
        print("[stderr]", r.stderr[:300])
    # 复核
    print("=== 复核 ===")
    bad = 0
    for t, (uk, _) in TABLES.items():
        ctype = column_type(t)
        cur = uk_cols(t, uk)
        ok = ctype == "bigint" and "deleted" in cur
        if not ok:
            bad += 1
        print(f"  {'OK ' if ok else 'BAD'} {t}: type={ctype} uk=({cur})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
