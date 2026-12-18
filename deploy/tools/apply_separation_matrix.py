#!/usr/bin/env python3
"""三权分立权限矩阵落地：按文件批量改写 @PreAuthorize。幂等，重复执行跳过。"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JAVA = os.path.join(ROOT, "backend", "src", "main", "java")

ADMIN = "@PreAuthorize(\"hasRole('ADMIN')\")"
SYS = "@PreAuthorize(\"hasAnyRole('ADMIN','SYS_ADMIN')\")"
SEC = "@PreAuthorize(\"hasAnyRole('ADMIN','SEC_ADMIN')\")"
AUD = "'AUDIT_ADMIN'"
SYSRO = "'SYS_ADMIN'"

# 文件 -> [(old, new, expected_count)]
RULES = {
    # ===== 系统管理面：SYS_ADMIN =====
    "com/audit/controller/SettingsController.java": [(ADMIN, SYS, -1)],
    "com/audit/controller/StorageController.java": [(ADMIN, SYS, -1)],
    "com/audit/controller/StorageLifecycleController.java": [(ADMIN, SYS, -1)],
    "com/audit/controller/NormalizationController.java": [(ADMIN, SYS, -1)],
    "com/audit/notify/NotificationController.java": [(ADMIN, SYS, -1)],
    "com/audit/collector/controller/CollectAgentController.java": [(ADMIN, SYS, -1)],
    "com/audit/collector/controller/CollectRuleController.java": [(ADMIN, SYS, -1)],
    "com/audit/collector/controller/CollectDatasourceController.java": [(ADMIN, SYS, -1)],
    "com/audit/collector/controller/CloudAccountController.java": [(ADMIN, SYS, -1)],
    # ===== 安全策略面：SEC_ADMIN =====
    "com/audit/controller/RuleController.java": [(ADMIN, SEC, -1)],
    "com/audit/analyze/access/AccessController.java": [(ADMIN, SEC, 5)],
    "com/audit/analyze/scenario/ScenarioController.java": [(ADMIN, SEC, -1)],
    "com/audit/compliance/ComplianceController.java": [(ADMIN, SEC, -1)],
    # ===== 保留 ADMIN 的业务操作面（三权均不可越） =====
    # ResponseController / CorrelationController / AssetController / ForensicController(deleteHistory)
    # / BehaviorController(handle) 不在此表
    # ===== 监督与分析面：AUDIT_ADMIN 补入读路径 =====
    "com/audit/analyze/forensic/ForensicController.java": [
        ("hasAnyRole('ADMIN','AUDITOR','OPERATOR')", "hasAnyRole('ADMIN','AUDITOR','OPERATOR'," + AUD + ")", 6),
        ("hasAnyRole('ADMIN','AUDITOR')", "hasAnyRole('ADMIN','AUDITOR'," + AUD + ")", 1),
    ],
    "com/audit/controller/ReportController.java": [
        ("hasAnyRole('ADMIN','AUDITOR')", "hasAnyRole('ADMIN','AUDITOR'," + AUD + ")", 2),
    ],
    "com/audit/compliance/ComplianceController.java": [
        ("hasAnyRole('ADMIN','AUDITOR')", "hasAnyRole('ADMIN','AUDITOR'," + AUD + ")", 1),
    ],
}

# 顺序敏感的文件：先做 hasAnyRole 扩展，再做 hasRole('ADMIN') 替换，避免 hasRole 被先展开后误匹配
ORDERED_RULES = {
    "com/audit/analyze/access/AccessController.java": [
        ("hasAnyRole('ADMIN','AUDITOR')", "hasAnyRole('ADMIN','AUDITOR'," + AUD + ",'SEC_ADMIN')", 4),
        (ADMIN, SEC, 5),
    ],
    "com/audit/analyze/cluster/ClusterController.java": [
        ("hasAnyRole('ADMIN','AUDITOR')", "hasAnyRole('ADMIN','AUDITOR'," + SYSRO + ")", 1),
        (ADMIN, SYS, 1),
    ],
    "com/audit/collector/controller/CollectDatasourceController.java": [
        ("hasAnyRole('ADMIN','AUDITOR')", "hasAnyRole('ADMIN','AUDITOR'," + SYSRO + ")", -1),
        ("hasAnyRole('ADMIN','AUDITOR','OPERATOR')", "hasAnyRole('ADMIN','AUDITOR','OPERATOR'," + SYSRO + ")", -1),
        (ADMIN, SYS, -1),
    ],
    "com/audit/collector/controller/CollectRuleController.java": [
        ("hasAnyRole('ADMIN','AUDITOR')", "hasAnyRole('ADMIN','AUDITOR'," + SYSRO + ")", -1),
        (ADMIN, SYS, -1),
    ],
    "com/audit/collector/controller/CloudAccountController.java": [
        ("hasAnyRole('ADMIN','AUDITOR')", "hasAnyRole('ADMIN','AUDITOR'," + SYSRO + ")", -1),
        (ADMIN, SYS, -1),
    ],
    "com/audit/collector/controller/CollectAgentController.java": [
        (ADMIN, SYS, -1),
    ],
}

# 行为基线：手动触发训练 = 安全策略操作 → SEC_ADMIN；异常处置 = 业务操作 → 保持 ADMIN
MANUAL = {
    "com/audit/analyze/behavior/BehaviorController.java": [
        ('@Operation(summary = "手动触发基线训练")\n    @PreAuthorize("hasRole(\'ADMIN\')")',
         '@Operation(summary = "手动触发基线训练")\n    @PreAuthorize("hasAnyRole(\'ADMIN\',\'SEC_ADMIN\')")'),
    ],
}


def apply(rel, rules, label):
    p = os.path.join(JAVA, rel.replace("/", os.sep))
    src = open(p, encoding="utf-8").read()
    total = 0
    for old, new, *rest in rules:
        expect = rest[0] if rest else -1
        n = src.count(old)
        if n == 0:
            print(f"  [skip] {rel}: '{old[:60]}...' 0 处（可能已改）")
            continue
        if expect >= 0 and n != expect:
            print(f"  [WARN] {rel}: 预期 {expect} 处，实际 {n} 处 -> '{old[:60]}...'")
        src = src.replace(old, new)
        total += n
    if total:
        open(p, "w", encoding="utf-8", newline="\n").write(src)
    print(f"[{label}] {rel}: 替换 {total} 处")


def main():
    for rel, rules in ORDERED_RULES.items():
        apply(rel, rules, "三权矩阵")
    for rel, rules in RULES.items():
        if rel in ORDERED_RULES:
            continue
        apply(rel, rules, "三权矩阵")
    for rel, rules in MANUAL.items():
        apply(rel, rules, "手工规则")
    print("完成")


if __name__ == "__main__":
    sys.exit(main())
