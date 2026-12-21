package com.audit.detection;

import com.audit.entity.SecurityRule;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.rule.RuleEngine;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Sigma 规则导入服务：解析 → 校验 → 幂等入库（同 ruleCode 存在则更新，内置规则冲突则跳过）→ 热加载规则引擎。
 *
 * <p>支持 {@code dryRun} 预览模式：只返回解析/校验结果与将执行的动作，不写库、不重载引擎。
 * 任一条解析失败不影响其他条目，逐条返回错误原因。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SigmaImportService {

    private final SecurityRuleMapper ruleMapper;
    private final RuleEngine ruleEngine;

    /**
     * @param content  YAML 内容（支持 <code>---</code> 多文档）
     * @param dryRun   true 只预览不落库
     * @param enabled  新导入规则是否直接启用（默认 true；更新已有规则时保持其原启用状态）
     */
    public Map<String, Object> importRules(String content, boolean dryRun, boolean enabled) {
        List<SigmaRuleParser.Outcome> outcomes = SigmaRuleParser.parseAll(content);

        int imported = 0, updated = 0, skipped = 0, failed = 0, wouldImport = 0, wouldUpdate = 0;
        List<Map<String, Object>> items = new ArrayList<>();
        for (SigmaRuleParser.Outcome o : outcomes) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("index", o.index());
            item.put("title", o.title());
            if (!o.ok()) {
                failed++;
                item.put("action", "FAILED");
                item.put("error", o.error());
                items.add(item);
                continue;
            }
            SigmaRuleParser.Parsed p = o.parsed();
            item.put("ruleCode", p.ruleCode());
            item.put("ruleName", p.title());
            item.put("ruleType", p.ruleType());
            item.put("ruleCategory", p.category());
            item.put("threatLevel", p.threatLevel());
            item.put("riskScore", p.riskScore());
            item.put("attackTactic", p.tactic());
            item.put("attackTechnique", p.technique());
            item.put("conditionExpr", p.conditionExpr());
            item.put("timeWindow", p.timeWindow());
            item.put("threshold", p.threshold());
            item.put("logsource", p.logsource());

            SecurityRule existing;
            try {
                existing = ruleMapper.selectByCode(p.ruleCode());
            } catch (Exception e) {
                failed++;
                item.put("action", "FAILED");
                item.put("error", "查询规则表失败: " + e.getMessage());
                items.add(item);
                continue;
            }
            if (existing != null && existing.getBuiltin() != null && existing.getBuiltin() == 1) {
                skipped++;
                item.put("action", "SKIPPED");
                item.put("message", "规则编码与内置规则冲突，已跳过");
                items.add(item);
                continue;
            }
            try {
                if (dryRun) {
                    if (existing != null) {
                        wouldUpdate++;
                        item.put("action", "WOULD_UPDATE");
                    } else {
                        wouldImport++;
                        item.put("action", "WOULD_IMPORT");
                    }
                    items.add(item);
                    continue;
                }
                if (existing != null) {
                    SecurityRule upd = new SecurityRule();
                    upd.setId(existing.getId());
                    fill(upd, p);
                    ruleMapper.updateById(upd);
                    updated++;
                    item.put("action", "UPDATED");
                    item.put("id", existing.getId());
                } else {
                    SecurityRule rule = new SecurityRule();
                    fill(rule, p);
                    rule.setRuleCode(p.ruleCode());
                    rule.setBuiltin(0);
                    rule.setEnabled(enabled ? 1 : 0);
                    rule.setHitCount(0L);
                    rule.setDeleted(0L);
                    ruleMapper.insert(rule);
                    imported++;
                    item.put("action", "IMPORTED");
                    item.put("id", rule.getId());
                }
            } catch (Exception e) {
                failed++;
                item.put("action", "FAILED");
                item.put("error", "写库失败: " + firstLine(e.getMessage()));
            }
            items.add(item);
        }

        boolean reloaded = false;
        if (!dryRun && (imported + updated) > 0) {
            reloaded = ruleEngine.reloadRulesQuietly();
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("total", outcomes.size());
        out.put("imported", imported);
        out.put("updated", updated);
        out.put("skipped", skipped);
        out.put("failed", failed);
        out.put("wouldImport", wouldImport);
        out.put("wouldUpdate", wouldUpdate);
        out.put("reloaded", reloaded);
        out.put("items", items);
        log.info("Sigma 导入完成: total={}, imported={}, updated={}, skipped={}, failed={}, dryRun={}",
                outcomes.size(), imported, updated, skipped, failed, dryRun);
        return out;
    }

    private static void fill(SecurityRule r, SigmaRuleParser.Parsed p) {
        r.setRuleName(p.title().length() > 128 ? p.title().substring(0, 128) : p.title());
        r.setRuleCategory(p.category());
        r.setAttackTactic(p.tactic());
        r.setAttackTechnique(p.technique());
        r.setAttackTacticName(p.tacticName());
        r.setRuleType(p.ruleType());
        r.setThreatLevel(p.threatLevel());
        r.setRiskScore(p.riskScore());
        r.setConditionExpr(p.conditionExpr());
        r.setTimeWindow(p.timeWindow());
        r.setThreshold(p.threshold());
        r.setDescription(p.description());
    }

    private static String firstLine(String s) {
        if (s == null) return "未知错误";
        int i = s.indexOf('\n');
        String line = i >= 0 ? s.substring(0, i) : s;
        return line.length() > 200 ? line.substring(0, 200) : line;
    }
}
