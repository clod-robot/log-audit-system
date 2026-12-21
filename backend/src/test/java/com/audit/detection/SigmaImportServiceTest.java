package com.audit.detection;

import com.audit.entity.SecurityRule;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.rule.RuleEngine;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/** Sigma 导入服务：dry-run / 新增 / 更新 / 内置冲突跳过 / 单条失败隔离 / 引擎重载 */
class SigmaImportServiceTest {

    private static final String GOOD_A = """
            title: Rule A
            id: sigma-a
            detection:
              selection:
                CommandLine|contains: 'certutil'
              condition: selection
            """;

    private static final String GOOD_B = """
            title: Rule B
            id: sigma-b
            level: high
            detection:
              selection:
                CommandLine|contains: 'mimikatz'
              condition: selection
            """;

    private static final String BAD = """
            title: Rule Bad
            detection:
              selection:
                Field|base64: 'AAAA'
              condition: selection
            """;

    @Test
    void dryRunPreviewsWithoutWritingOrReloading() {
        SecurityRuleMapper mapper = mock(SecurityRuleMapper.class);
        RuleEngine engine = mock(RuleEngine.class);
        when(mapper.selectByCode(any())).thenReturn(null);
        SigmaImportService svc = new SigmaImportService(mapper, engine);

        Map<String, Object> out = svc.importRules(GOOD_A + "---\n" + BAD, true, true);

        assertEquals(true, out.get("dryRun"));
        assertEquals(2, out.get("total"));
        assertEquals(0, out.get("imported"));
        assertEquals(1, out.get("failed"));
        assertEquals(1, out.get("wouldImport"));
        verify(mapper, never()).insert(any());
        verify(mapper, never()).updateById(any());
        verifyNoInteractions(engine);
    }

    @Test
    void importsNewRulesAndReloadsEngine() {
        SecurityRuleMapper mapper = mock(SecurityRuleMapper.class);
        RuleEngine engine = mock(RuleEngine.class);
        when(mapper.selectByCode(any())).thenReturn(null);
        when(engine.reloadRulesQuietly()).thenReturn(true);
        SigmaImportService svc = new SigmaImportService(mapper, engine);

        Map<String, Object> out = svc.importRules(GOOD_A, false, false);

        assertEquals(1, out.get("imported"));
        assertEquals(0, out.get("failed"));
        assertEquals(true, out.get("reloaded"));
        ArgumentCaptor<SecurityRule> cap = ArgumentCaptor.forClass(SecurityRule.class);
        verify(mapper).insert(cap.capture());
        SecurityRule saved = cap.getValue();
        assertEquals(0, saved.getBuiltin());
        assertEquals(0, saved.getEnabled(), "enabled=false 时应导入为停用");
        assertEquals("simple", saved.getRuleType());
        assertTrue(saved.getConditionExpr().startsWith("(?is)"));
        verify(engine, times(1)).reloadRulesQuietly();
    }

    @Test
    void updatesExistingCustomRuleButSkipsBuiltinConflict() {
        SecurityRuleMapper mapper = mock(SecurityRuleMapper.class);
        RuleEngine engine = mock(RuleEngine.class);
        SigmaRuleParser.Parsed pa = SigmaRuleParser.parseAll(GOOD_A).get(0).parsed();
        SigmaRuleParser.Parsed pb = SigmaRuleParser.parseAll(GOOD_B).get(0).parsed();

        SecurityRule custom = new SecurityRule();
        custom.setId(11L);
        custom.setBuiltin(0);
        custom.setRuleCode(pa.ruleCode());
        SecurityRule builtin = new SecurityRule();
        builtin.setId(22L);
        builtin.setBuiltin(1);
        builtin.setRuleCode(pb.ruleCode());
        when(mapper.selectByCode(pa.ruleCode())).thenReturn(custom);
        when(mapper.selectByCode(pb.ruleCode())).thenReturn(builtin);
        SigmaImportService svc = new SigmaImportService(mapper, engine);

        Map<String, Object> out = svc.importRules(GOOD_A + "---\n" + GOOD_B, false, true);

        assertEquals(0, out.get("imported"));
        assertEquals(1, out.get("updated"));
        assertEquals(1, out.get("skipped"));
        verify(mapper).updateById(argThat(r -> Long.valueOf(11L).equals(((SecurityRule) r).getId())
                && "simple".equals(((SecurityRule) r).getRuleType())
                && ((SecurityRule) r).getConditionExpr() != null));
        verify(mapper, never()).insert(any());
        verify(engine).reloadRulesQuietly();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) out.get("items");
        assertEquals("UPDATED", items.get(0).get("action"));
        assertEquals("SKIPPED", items.get(1).get("action"));
    }

    @Test
    void singleFailureDoesNotBlockOtherRules() {
        SecurityRuleMapper mapper = mock(SecurityRuleMapper.class);
        RuleEngine engine = mock(RuleEngine.class);
        when(mapper.selectByCode(any())).thenReturn(null);
        SigmaImportService svc = new SigmaImportService(mapper, engine);

        Map<String, Object> out = svc.importRules(BAD + "---\n" + GOOD_A, false, true);
        assertEquals(1, out.get("failed"));
        assertEquals(1, out.get("imported"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) out.get("items");
        assertEquals("FAILED", items.get(0).get("action"));
        assertTrue(String.valueOf(items.get(0).get("error")).contains("base64"));
        assertEquals("IMPORTED", items.get(1).get("action"));
    }

    @Test
    void noReloadWhenNothingChanged() {
        SecurityRuleMapper mapper = mock(SecurityRuleMapper.class);
        RuleEngine engine = mock(RuleEngine.class);
        SigmaImportService svc = new SigmaImportService(mapper, engine);
        Map<String, Object> out = svc.importRules(BAD, false, true);
        assertEquals(1, out.get("failed"));
        assertEquals(false, out.get("reloaded"));
        verifyNoInteractions(engine);
    }
}
