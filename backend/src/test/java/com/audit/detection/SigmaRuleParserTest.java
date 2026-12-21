package com.audit.detection;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Sigma 子集解析器测试：字段/修饰符/condition 逻辑/阈值/ATT&CK 标签/长度限制与逐条错误上报。
 */
class SigmaRuleParserTest {

    private static SigmaRuleParser.Parsed one(String yaml) {
        List<SigmaRuleParser.Outcome> outs = SigmaRuleParser.parseAll(yaml);
        assertEquals(1, outs.size());
        SigmaRuleParser.Outcome o = outs.get(0);
        assertTrue(o.ok(), "应解析成功: " + o.error());
        return o.parsed();
    }

    private static String err(String yaml) {
        List<SigmaRuleParser.Outcome> outs = SigmaRuleParser.parseAll(yaml);
        SigmaRuleParser.Outcome o = outs.get(0);
        assertFalse(o.ok(), "应解析失败");
        return o.error();
    }

    private static boolean matches(String regex, String text) {
        return Pattern.compile(regex).matcher(text).find();
    }

    @Test
    void publicSigmaStyleRuleMapsToRegexAndAttackFields() {
        String yaml = """
                title: Suspicious PowerShell Encoded Command
                id: 12345678-abcd-ef00-1111-222233334444
                description: Detects encoded powershell command lines
                level: high
                tags:
                  - attack.execution
                  - attack.t1059.001
                logsource:
                  category: process_creation
                  product: windows
                detection:
                  selection:
                    CommandLine|contains:
                      - '-enc'
                      - '-EncodedCommand'
                  condition: selection
                """;
        SigmaRuleParser.Parsed p = one(yaml);
        assertEquals("SIGMA-", p.ruleCode().substring(0, 6));
        assertEquals("simple", p.ruleType());
        assertEquals(4, p.threatLevel());
        assertEquals(80, p.riskScore());
        assertEquals("Execution", p.tactic());
        assertEquals("执行", p.tacticName());
        assertEquals("T1059", p.technique());
        assertEquals("恶意代码", p.category());
        assertEquals("category=process_creation, product=windows", p.logsource());
        assertTrue(matches(p.conditionExpr(), "powershell.exe -EncodedCommand SQBFAFgA"));
        assertTrue(matches(p.conditionExpr(), "cmd /c -enc AAAA"), "大小写不敏感");
        assertFalse(matches(p.conditionExpr(), "powershell.exe -File test.ps1"));
    }

    @Test
    void multiFieldAndNotFilterSemantics() {
        String yaml = """
                title: Admin Login Fail Excluding Service Account
                level: medium
                detection:
                  selection:
                    User: admin
                    EventID: 4625
                  filter:
                    User: svc_backup
                  condition: selection and not filter
                """;
        SigmaRuleParser.Parsed p = one(yaml);
        String re = p.conditionExpr();
        assertTrue(matches(re, "login failed User: admin EventID: 4625 from 10.0.0.5"));
        assertFalse(matches(re, "login failed EventID: 4625 User: alice"), "User 不满足时不应命中");
        assertFalse(matches(re, "login failed EventID: 4625 User: admin svc_backup"),
                "命中 filter 的 excluded 事件必须被排除");
        // default (未带修饰符) 为等值词边界匹配：admin 不应匹配 administratorX 之类的更长标识
        assertFalse(matches(re, "User: administratorX EventID: 4625"));
    }

    @Test
    void conditionBooleanOrParenthesesAndQuantifiers() {
        String yaml = """
                title: Quantifier Rule
                detection:
                  selection_a:
                    CommandLine|contains: 'whoami'
                  selection_b:
                    CommandLine|contains: 'net user'
                  filter_x:
                    User|startswith: 'svc_'
                  condition: (1 of selection*) and not filter_x
                """;
        SigmaRuleParser.Parsed p = one(yaml);
        assertTrue(matches(p.conditionExpr(), "cmd /c whoami /all"));
        assertTrue(matches(p.conditionExpr(), "cmd /c net user add"));
        assertFalse(matches(p.conditionExpr(), "cmd /c net user svc_app"), "filter_x 命中应排除");
        assertFalse(matches(p.conditionExpr(), "cmd /c dir"));
    }

    @Test
    void allOfThemRequiresEverySelection() {
        String yaml = """
                title: All Of Them
                detection:
                  s1:
                    Image|endswith: 'cmd.exe'
                  s2:
                    ParentImage|endswith: 'excel.exe'
                  condition: all of them
                """;
        SigmaRuleParser.Parsed p = one(yaml);
        assertTrue(matches(p.conditionExpr(), "Image=C:\\Windows\\cmd.exe ParentImage=C:\\excel.exe"));
        assertFalse(matches(p.conditionExpr(), "Image=C:\\Windows\\cmd.exe"));
    }

    @Test
    void countConditionMapsToThresholdRuleWithTimeframe() {
        String yaml = """
                title: Brute Force Multiple Failed Logins
                level: high
                detection:
                  selection:
                    EventID: 4625
                    EventName|contains: 'failed'
                  timeframe: 5m
                  condition: selection | count() by User > 8
                """;
        SigmaRuleParser.Parsed p = one(yaml);
        assertEquals("threshold", p.ruleType());
        assertEquals(9, p.threshold(), "count() > 8 等价于阈值 9");
        assertEquals(300, p.timeWindow());
        assertTrue(matches(p.conditionExpr(), "EventID: 4625 failed login for bob"));
        assertFalse(matches(p.conditionExpr(), "EventID: 4625 success login"));
    }

    @Test
    void keywordListSelectionMatchesAnyKeyword() {
        String yaml = """
                title: Keyword Rule
                detection:
                  keywords:
                    - 'mimikatz'
                    - 'sekurlsa::'
                  condition: keywords
                """;
        SigmaRuleParser.Parsed p = one(yaml);
        assertTrue(matches(p.conditionExpr(), "tool mimikatz.exe invoked"));
        assertTrue(matches(p.conditionExpr(), "lsadump sekurlsa::logonpasswords"));
        assertFalse(matches(p.conditionExpr(), "normal login"));
    }

    @Test
    void unsupportedModifierAndBadConditionAreReportedPerRule() {
        String badModifier = """
                title: Bad Modifier
                detection:
                  selection:
                    Field|base64: 'AAAA'
                  condition: selection
                """;
        assertTrue(err(badModifier).contains("base64"));

        String badSelectionRef = """
                title: Bad Ref
                detection:
                  selection:
                    Field: x
                  condition: selection and not_exists
                """;
        assertTrue(err(badSelectionRef).contains("不存在"));

        String missingCondition = """
                title: No Condition
                detection:
                  selection:
                    Field: x
                """;
        assertTrue(err(missingCondition).contains("condition"));

        String badLevel = """
                title: Bad Level
                level: extreme
                detection:
                  selection:
                    Field: x
                  condition: selection
                """;
        assertTrue(err(badLevel).contains("level"));

        // 构造超长编译结果：多个 selection 用 or 串联超过 512 字符
        StringBuilder y = new StringBuilder("title: Too Long\nlevel: low\ndetection:\n");
        for (int i = 0; i < 12; i++) {
            y.append("  s").append(i).append(":\n    CommandLine|contains: 'keyword").append(i)
                    .append("_").append("z".repeat(20)).append("'\n");
        }
        y.append("  condition: ").append(repeatedOr());
        String tooLongErr = err(y.toString());
        assertTrue(tooLongErr.contains("超过上限"), tooLongErr);
    }

    private static String repeatedOr() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 12; i++) {
            if (i > 0) sb.append(" or ");
            sb.append("s").append(i);
        }
        return sb.toString();
    }

    @Test
    void multiDocumentReportsErrorOnlyForBadRuleAndKeepsGoodOnes() {
        String yaml = """
                title: Good Rule One
                detection:
                  selection:
                    CommandLine|contains: 'certutil'
                  condition: selection
                ---
                title: Broken Rule
                detection:
                  selection:
                    CommandLine|cidr: '10.0.0.0/8'
                  condition: selection
                ---
                title: Good Rule Two
                level: critical
                tags:
                  - attack.credential_access
                  - attack.t1110
                detection:
                  selection:
                    EventName|contains: 'failed'
                  condition: selection
                """;
        List<SigmaRuleParser.Outcome> outs = SigmaRuleParser.parseAll(yaml);
        assertEquals(3, outs.size());
        assertTrue(outs.get(0).ok());
        assertFalse(outs.get(1).ok());
        assertTrue(outs.get(1).error().contains("cidr"));
        assertTrue(outs.get(2).ok());
        SigmaRuleParser.Parsed p = outs.get(2).parsed();
        assertEquals("Credential-Access", p.tactic());
        assertEquals("凭据访问", p.tacticName());
        assertEquals("T1110", p.technique());
        assertEquals("暴力破解", p.category());
        assertEquals(5, p.threatLevel());
        assertEquals(100, p.riskScore());
    }

    @Test
    void sameSigmaIdProducesStableRuleCode() {
        String a = """
                title: Stable A
                id: stable-id-001
                detection:
                  s:
                    Field: x
                  condition: s
                """;
        String b = """
                title: Stable A Renamed
                id: stable-id-001
                detection:
                  s:
                    Field: y
                  condition: s
                """;
        assertEquals(one(a).ruleCode(), one(b).ruleCode());
        assertEquals(16, one(a).ruleCode().length(), "SIGMA- + 10 位哈希");
    }

    @Test
    void emptyContentIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> SigmaRuleParser.parseAll("   "));
        assertThrows(IllegalArgumentException.class,
                () -> SigmaRuleParser.parseAll("# only comment\n---\n"));
    }
}
