#!/usr/bin/env python3
"""软删除策略统一改造（删除令牌方案）：

11 张带业务唯一键的表：deleted TINYINT → BIGINT，唯一键追加 deleted 列，
deleteById 由 SET deleted=1 改为 SET deleted=id（删除令牌），
实体 deleted 字段 Integer → Long，拦截器按字段类型填充 0/0L。

幂等：重复执行自动跳过已完成项。
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BACKEND = os.path.join(ROOT, "backend", "src", "main")

# 表 -> (唯一键名, 唯一键列)
TOKEN_TABLES = {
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

# 实体类名（与表一一对应，首字母大写单数化由下面映射给出）
ENTITY_OF = {
    "security_rule": "SecurityRule",
    "sys_user": "SysUser",
    "sys_role": "SysRole",
    "sys_dept": "SysDept",
    "security_scenario": "SecurityScenario",
    "compliance_standard": "ComplianceStandard",
    "compliance_check": "ComplianceCheck",
    "report_template": "ReportTemplate",
    "collect_agent": "CollectAgent",
    "cloud_resource": "CloudResource",
    "cluster_node": "ClusterNode",
}


def patch_schema():
    p = os.path.join(ROOT, "infra", "mysql", "init", "schema.sql")
    sql = open(p, encoding="utf-8").read()
    changed = 0
    for t, (uk, cols) in TOKEN_TABLES.items():
        m = re.search(r"(CREATE TABLE IF NOT EXISTS %s \(.*?\)\s*ENGINE)" % re.escape(t), sql, re.S)
        if not m:
            print(f"[schema] 未找到表 {t}")
            continue
        body = m.group(1)
        new_body = body
        # 1. deleted 列 TINYINT -> BIGINT（仅当该表块内还未改过）
        new_body2 = re.sub(r"(\bdeleted\s+)TINYINT(\s+DEFAULT 0)", r"\1BIGINT NOT NULL\2", new_body)
        if new_body2 != new_body:
            changed += 1
        new_body = new_body2
        # 2. 唯一键追加 deleted
        pat = r"UNIQUE KEY %s \(([^)]*)\)" % re.escape(uk)
        if re.search(pat, new_body) and f"{uk} (" in new_body and not re.search(
                pat.replace(r"([^{)]*)", r"[^)]*,\s*deleted\s*\)"), new_body):
            new_body = re.sub(pat, lambda mm: f"UNIQUE KEY {uk} ({mm.group(1).strip()}, deleted)", new_body)
        if new_body != body:
            sql = sql.replace(body, new_body)
    open(p, "w", encoding="utf-8", newline="\n").write(sql)
    print(f"[schema] schema.sql 更新 {changed} 张表的 deleted 列类型")


def patch_entities():
    for t, cls in ENTITY_OF.items():
        hits = []
        for dirpath, _, files in os.walk(os.path.join(BACKEND, "java")):
            for f in files:
                if f == cls + ".java":
                    hits.append(os.path.join(dirpath, f))
        if len(hits) != 1:
            print(f"[entity] {cls}: 找到 {len(hits)} 个文件，跳过")
            continue
        p = hits[0]
        src = open(p, encoding="utf-8").read()
        new = src.replace("private Integer deleted;", "private Long deleted;")
        if new != src:
            open(p, "w", encoding="utf-8", newline="\n").write(new)
            print(f"[entity] {cls}.java deleted Integer -> Long")


def patch_xmls():
    mapper_dir = os.path.join(BACKEND, "resources", "mapper")
    for t in TOKEN_TABLES:
        xml_name = None
        for cand in (ENTITY_OF[t] + "Mapper.xml",):
            p = os.path.join(mapper_dir, cand)
            if os.path.isfile(p):
                xml_name = cand
                break
        if not xml_name:
            print(f"[xml] {t}: 未找到 XML")
            continue
        p = os.path.join(mapper_dir, xml_name)
        src = open(p, encoding="utf-8").read()
        new = re.sub(
            r'(<update id="deleteById">)\s*UPDATE %s SET deleted = 1 WHERE id = #\{id\}\s*(</update>)' % t,
            r'\1\n    <!-- 删除令牌：deleted=id 保证唯一键 (业务键, deleted) 永不冲突，deleted=0 恒为存活行 -->\n'
            r'    UPDATE %s SET deleted = id WHERE id = #\{id\} AND deleted = 0\n    \2' % t,
            src)
        if new != src:
            open(p, "w", encoding="utf-8", newline="\n").write(new)
            print(f"[xml] {xml_name} deleteById -> 删除令牌")
        else:
            print(f"[xml] {xml_name} 无需修改")


def patch_interceptor():
    p = os.path.join(BACKEND, "java", "com", "audit", "mybatis", "AuditFillInterceptor.java")
    src = open(p, encoding="utf-8").read()
    old = """        Field deleted = field(entity, "deleted");
        if (deleted != null && deleted.getType() == Integer.class && get(entity, deleted) == null) {
            set(entity, deleted, 0);
        }"""
    new = """        Field deleted = field(entity, "deleted");
        if (deleted != null && get(entity, deleted) == null) {
            // 标志软删表 Integer=0；删除令牌表 BIGINT 用 0L（存活行恒为 0，被删行为主键 id）
            if (deleted.getType() == Integer.class) {
                set(entity, deleted, 0);
            } else if (deleted.getType() == Long.class) {
                set(entity, deleted, 0L);
            }
        }"""
    if old in src:
        open(p, "w", encoding="utf-8", newline="\n").write(src.replace(old, new))
        print("[interceptor] AuditFillInterceptor 支持 Long deleted")
    else:
        print("[interceptor] 无需修改")


def patch_callers():
    calls = [
        ("com/audit/analyze/access/AccessControlService.java", 4),
        ("com/audit/analyze/cluster/ClusterService.java", 2),
        ("com/audit/controller/RuleController.java", 1),
    ]
    for rel, _ in calls:
        p = os.path.join(BACKEND, "java", rel.replace("/", os.sep))
        src = open(p, encoding="utf-8").read()
        # 仅替换实体为令牌表的 setDeleted(0)；Asset 相关文件不在列表内
        new = re.sub(r"\.setDeleted\(0\);", ".setDeleted(0L);", src)
        if new != src:
            open(p, "w", encoding="utf-8", newline="\n").write(new)
            print(f"[caller] {rel} setDeleted(0) -> setDeleted(0L)")
        else:
            print(f"[caller] {rel} 无需修改")


def main():
    patch_schema()
    patch_entities()
    patch_xmls()
    patch_interceptor()
    patch_callers()
    print("完成")


if __name__ == "__main__":
    sys.exit(main())
