package com.audit.threatintel;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** ATT&CK 战术映射测试 */
class AttackTacticTest {

    @Test
    void hasFourteenTactics() {
        assertEquals(14, AttackTactic.TACTICS.size());
    }

    @Test
    void everyRuleCategoryMapsToValidTactic() {
        String[] categories = {"暴力破解", "C&C通信", "账号异常", "权限提升", "数据外泄",
                "恶意代码", "网络攻击", "合规基线", "数据库审计", "应用攻击"};
        for (String c : categories) {
            AttackTactic.Mapping m = AttackTactic.of(c);
            assertNotNull(m, "分类应映射: " + c);
            assertTrue(AttackTactic.validTactic(m.tactic()), "战术应合法: " + c);
            assertTrue(m.technique().matches("T\\d+"), "技术编号应形如 Txxxx: " + c);
        }
    }

    @Test
    void unknownCategoryReturnsNull() {
        assertNull(AttackTactic.of("不存在分类"));
        assertNull(AttackTactic.of(null));
    }

    @Test
    void tacticNameLookup() {
        assertEquals("凭据访问", AttackTactic.name("Credential-Access"));
        assertNull(AttackTactic.name("Not-A-Tactic"));
    }
}
