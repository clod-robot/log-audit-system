package com.audit.security;

import com.audit.analyze.asset.AssetLifecycleController;
import com.audit.analyze.correlation.CorrelationController;
import com.audit.analyze.response.ResponseController;
import com.audit.analyze.scenario.ScenarioController;
import com.audit.compliance.ComplianceController;
import com.audit.controller.AssetController;
import com.audit.report.ReportCatalogController;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.prepost.PreAuthorize;

import java.lang.reflect.Method;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 回归测试：管理/安全数据读取接口必须带方法级角色限制，
 * 防止仅登录用户（如 VIEWER）绕过前端菜单直接调用读取全量资产、事件链、合规态势或联动凭据。
 */
class ControllerAuthorizationTest {

    private static void assertPreAuth(Class<?> controller, String methodName, String... expectedTokens) {
        Method m = Arrays.stream(controller.getDeclaredMethods())
                .filter(x -> x.getName().equals(methodName))
                .findFirst()
                .orElseThrow(() -> new AssertionError(controller.getSimpleName() + "." + methodName + " 不存在"));
        PreAuthorize ann = m.getAnnotation(PreAuthorize.class);
        assertTrue(ann != null, controller.getSimpleName() + "." + methodName + " 缺少 @PreAuthorize");
        String expr = ann.value();
        for (String token : expectedTokens) {
            assertTrue(expr.contains(token),
                    controller.getSimpleName() + "." + methodName + " 授权表达式应包含 " + token + "，实际: " + expr);
        }
    }

    @Test
    void responseEndpointsAreAdminOnly() {
        assertPreAuth(ResponseController.class, "actions", "hasRole('ADMIN')");
        assertPreAuth(ResponseController.class, "rules", "hasRole('ADMIN')");
        assertPreAuth(ResponseController.class, "executions", "hasRole('ADMIN')");
        assertPreAuth(ResponseController.class, "summary", "hasRole('ADMIN')");
    }

    @Test
    void correlationReadsRequireAllScopeRoles() {
        for (String m : new String[]{"chains", "chainDetail", "statistics"}) {
            assertPreAuth(CorrelationController.class, m, "ADMIN", "AUDITOR", "AUDIT_ADMIN");
        }
    }

    @Test
    void scenarioReadsRequireRuleViewRoles() {
        for (String m : new String[]{"list", "overview", "cisRules"}) {
            assertPreAuth(ScenarioController.class, m, "ADMIN", "AUDITOR", "SEC_ADMIN", "AUDIT_ADMIN");
        }
    }

    @Test
    void complianceReadsRequireComplianceViewRoles() {
        for (String m : new String[]{"standards", "overview", "checks", "history", "domains"}) {
            assertPreAuth(ComplianceController.class, m, "ADMIN", "AUDITOR", "SEC_ADMIN", "AUDIT_ADMIN");
        }
    }

    @Test
    void assetReadsRequireAssetViewRoles() {
        assertPreAuth(AssetController.class, "page", "ADMIN", "AUDITOR", "OPERATOR", "SYS_ADMIN", "AUDIT_ADMIN");
        assertPreAuth(AssetController.class, "statistics", "ADMIN", "AUDITOR", "OPERATOR", "SYS_ADMIN", "AUDIT_ADMIN");
        assertPreAuth(AssetLifecycleController.class, "profile", "ADMIN", "AUDITOR", "OPERATOR", "SYS_ADMIN", "AUDIT_ADMIN");
        assertPreAuth(AssetLifecycleController.class, "detail", "ADMIN", "AUDITOR", "OPERATOR", "SYS_ADMIN", "AUDIT_ADMIN");
    }

    @Test
    void reportCatalogReadsRequireReportRoles() {
        for (String m : new String[]{"facets", "catalog", "records"}) {
            assertPreAuth(ReportCatalogController.class, m, "ADMIN", "AUDITOR", "OPERATOR", "AUDIT_ADMIN");
        }
    }

    @Test
    void reportDefinitionReadsRequireReportRoles() {
        for (String m : new String[]{"dictionary", "list"}) {
            assertPreAuth(com.audit.report.CustomReportController.class, m,
                    "ADMIN", "AUDITOR", "OPERATOR", "AUDIT_ADMIN");
        }
        assertPreAuth(com.audit.controller.ReportController.class, "templates",
                "ADMIN", "AUDITOR", "OPERATOR", "AUDIT_ADMIN");
    }

    @Test
    void uebaRiskReadsAndModelWritesAreRoleRestricted() {
        for (String m : new String[]{"entities", "top", "detail", "summary", "models", "states"}) {
            assertPreAuth(com.audit.ueba.UebaController.class, m, "ADMIN", "AUDITOR", "SEC_ADMIN", "AUDIT_ADMIN");
        }
        for (String m : new String[]{"recalc", "train", "toggle"}) {
            assertPreAuth(com.audit.ueba.UebaController.class, m, "hasAnyRole('ADMIN','SEC_ADMIN')");
        }
    }

    @Test
    void soarReadsAndWritesUseScopedRoles() {
        // 读：四类只读/管理角色均可查看剧本、执行轨迹、审批与导出
        for (String m : new String[]{"actions", "playbooks", "playbook", "executions", "executionDetail",
                "exportExecutions", "approvals", "exportApprovals", "summary"}) {
            assertPreAuth(com.audit.soar.SoarController.class, m,
                    "hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')");
        }
        // 写：仅 ADMIN / SEC_ADMIN（含动作目录、剧本编辑、手动运行、取消、审批决定、过期清理），只读角色不得写入
        for (String m : new String[]{"saveAction", "toggleAction", "deleteAction", "savePlaybook",
                "togglePlaybook", "deletePlaybook", "runPlaybook", "cancelExecution", "decide",
                "cleanupExecutions"}) {
            assertPreAuth(com.audit.soar.SoarController.class, m, "hasAnyRole('ADMIN','SEC_ADMIN')");
            Method method = Arrays.stream(com.audit.soar.SoarController.class.getDeclaredMethods())
                    .filter(x -> x.getName().equals(m)).findFirst().orElseThrow();
            String expr = method.getAnnotation(PreAuthorize.class).value();
            assertTrue(!expr.contains("AUDITOR") && !expr.contains("AUDIT_ADMIN"),
                    "SOAR 写接口 " + m + " 不得放给只读角色，实际: " + expr);
        }
    }
}
