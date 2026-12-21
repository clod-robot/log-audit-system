package com.audit.soar;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** R4 条件表达式求值器：比较、文本运算、逻辑组合、嵌套变量与语法错误 */
class ConditionEvaluatorTest {

    private static Map<String, Object> vars() {
        Map<String, Object> v = new HashMap<>();
        v.put("threatLevel", 4);
        v.put("riskScore", "85.5");
        v.put("sourceIp", "10.0.0.8");
        v.put("userName", "admin");
        v.put("alertTitle", "暴力破解登录");
        v.put("alertType", "暴力破解");
        v.put("dryRun", false);
        v.put("empty", "");
        Map<String, Object> nested = new HashMap<>();
        nested.put("severity", "high");
        v.put("alert", nested);
        return v;
    }

    @Test
    void numericAndStringComparisons() {
        Map<String, Object> v = vars();
        assertTrue(ConditionEvaluator.evaluate("threatLevel >= 4", v));
        assertFalse(ConditionEvaluator.evaluate("threatLevel > 4", v));
        assertTrue(ConditionEvaluator.evaluate("threatLevel == 4", v));
        assertTrue(ConditionEvaluator.evaluate("riskScore > 80", v));
        assertTrue(ConditionEvaluator.evaluate("sourceIp == '10.0.0.8'", v));
        assertTrue(ConditionEvaluator.evaluate("userName != \"root\"", v));
        assertTrue(ConditionEvaluator.evaluate("alertTitle >= 'a'", v));
    }

    @Test
    void textOperators() {
        Map<String, Object> v = vars();
        assertTrue(ConditionEvaluator.evaluate("alertTitle contains '暴力'", v));
        assertFalse(ConditionEvaluator.evaluate("alertTitle contains '爆破'", v));
        assertTrue(ConditionEvaluator.evaluate("sourceIp startsWith '10.0.'", v));
        assertTrue(ConditionEvaluator.evaluate("sourceIp endsWith '.8'", v));
        assertTrue(ConditionEvaluator.evaluate("sourceIp matches '^10\\\\.0\\\\.0\\\\.[0-9]+$'", v));
        assertTrue(ConditionEvaluator.evaluate("userName in ('root', 'admin', 'system')", v));
        assertFalse(ConditionEvaluator.evaluate("userName in ('root', 'guest')", v));
        assertTrue(ConditionEvaluator.evaluate("threatLevel in (3, 4, 5)", v));
    }

    @Test
    void logicAndParentheses() {
        Map<String, Object> v = vars();
        assertTrue(ConditionEvaluator.evaluate("threatLevel >= 4 && sourceIp startsWith '10.'", v));
        assertTrue(ConditionEvaluator.evaluate("threatLevel >= 4 and userName == 'admin'", v));
        assertFalse(ConditionEvaluator.evaluate("threatLevel >= 5 || userName == 'root'", v));
        assertTrue(ConditionEvaluator.evaluate("threatLevel >= 4 || userName == 'root'", v));
        assertTrue(ConditionEvaluator.evaluate("not (userName == 'root')", v));
        assertTrue(ConditionEvaluator.evaluate("!(userName == 'root' || threatLevel < 2)", v));
        assertTrue(ConditionEvaluator.evaluate("(threatLevel >= 3 && userName == 'admin') || false", v));
        assertTrue(ConditionEvaluator.evaluate("true", v));
        assertFalse(ConditionEvaluator.evaluate("false", v));
    }

    @Test
    void nullMissingAndNestedVariables() {
        Map<String, Object> v = vars();
        assertTrue(ConditionEvaluator.evaluate("missingField == null", v));
        assertTrue(ConditionEvaluator.evaluate("missingField != 'x'", v));
        assertFalse(ConditionEvaluator.evaluate("missingField != null", v));
        assertTrue(ConditionEvaluator.evaluate("alert.severity == 'high'", v));
        assertTrue(ConditionEvaluator.evaluate("alert.severity in ('high', 'critical')", v));
        assertFalse(ConditionEvaluator.evaluate("alert.missing == 'x'", v));
    }

    @Test
    void truthinessOfBareVariables() {
        assertTrue(ConditionEvaluator.truthy(1));
        assertFalse(ConditionEvaluator.truthy(0));
        assertFalse(ConditionEvaluator.truthy(""));
        assertFalse(ConditionEvaluator.truthy("  "));
        assertFalse(ConditionEvaluator.truthy("false"));
        assertFalse(ConditionEvaluator.truthy(null));
        assertTrue(ConditionEvaluator.truthy("x"));
        assertTrue(ConditionEvaluator.evaluate("userName", vars()));
        assertFalse(ConditionEvaluator.evaluate("empty", vars()));
        assertFalse(ConditionEvaluator.evaluate("dryRun", vars()));
        assertTrue(ConditionEvaluator.evaluate("!dryRun", vars()));
    }

    @Test
    void syntaxAndLimitErrors() {
        assertThrows(IllegalArgumentException.class, () -> ConditionEvaluator.evaluate("", vars()));
        assertThrows(IllegalArgumentException.class, () -> ConditionEvaluator.evaluate("   ", vars()));
        assertThrows(IllegalArgumentException.class, () -> ConditionEvaluator.evaluate("userName == 'a", vars()));
        assertThrows(IllegalArgumentException.class, () -> ConditionEvaluator.evaluate("userName == 'a' &&", vars()));
        assertThrows(IllegalArgumentException.class, () -> ConditionEvaluator.evaluate("(threatLevel > 1", vars()));
        assertThrows(IllegalArgumentException.class, () -> ConditionEvaluator.evaluate("threatLevel > 1)", vars()));
        assertThrows(IllegalArgumentException.class, () -> ConditionEvaluator.evaluate("userName @ 'x'", vars()));
        assertThrows(IllegalArgumentException.class, () -> ConditionEvaluator.evaluate("userName in ()", vars()));
        assertThrows(IllegalArgumentException.class, () -> ConditionEvaluator.evaluate("userName in ('a'", vars()));
        assertThrows(IllegalArgumentException.class, () -> ConditionEvaluator.evaluate("12.3.4 > 1", vars()));
        String longExpr = "userName == '" + "a".repeat(600) + "'";
        assertThrows(IllegalArgumentException.class, () -> ConditionEvaluator.evaluate(longExpr, vars()));
    }

    @Test
    void validateOnlyCompilesWithoutEvaluating() {
        assertDoesNotThrow(() -> ConditionEvaluator.validate("threatLevel >= 4 && sourceIp != ''"));
        assertThrows(IllegalArgumentException.class, () -> ConditionEvaluator.validate("threatLevel >>> 4"));
    }
}
