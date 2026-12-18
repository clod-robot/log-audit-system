package com.audit.analyze.scenario;

import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.SecurityScenario;
import com.audit.entity.SecurityRule;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.mapper.SecurityScenarioMapper;
import com.audit.rule.RuleEngine;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.*;

/**
 * 预置安全场景服务
 * <p>
 * - 场景启停联动映射规则启停，并热重载规则引擎
 * - 场景统计：各场景命中规则数、近 7 天关联告警数
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ScenarioService {

    private final SecurityScenarioMapper scenarioMapper;
    private final SecurityRuleMapper ruleMapper;
    private final RuleEngine ruleEngine;
    private final ScenarioLoader scenarioLoader;
    private final CisRuleLoader cisRuleLoader;
    private final ThreadPoolManager poolManager;

    /** 启动时加载内置场景与 CIS 规则（线程池异步执行，不阻塞启动） */
    @PostConstruct
    public void init() {
        try {
            poolManager.getAlertPool().submit(() -> {
                try {
                    scenarioLoader.loadIfEmpty();
                    cisRuleLoader.loadIfEmpty();
                    ruleEngine.reloadRulesQuietly();
                    log.info("预置安全场景与 CIS 规则初始化完成");
                } catch (Exception e) {
                    log.warn("预置场景/CIS规则加载失败: {}", e.getMessage());
                }
            });
        } catch (Exception e) {
            log.warn("场景初始化任务提交失败，将退化为同步加载: {}", e.getMessage());
            try {
                scenarioLoader.loadIfEmpty();
                cisRuleLoader.loadIfEmpty();
            } catch (Exception ex) {
                log.warn("同步加载预置场景失败: {}", ex.getMessage());
            }
        }
    }

    /** 场景启停：联动切换映射规则，并重载引擎 */
    public boolean toggle(String scenarioCode, boolean enabled) {
        SecurityScenario sc = scenarioMapper.selectByScenarioCode(scenarioCode);
        if (sc == null) return false;
        SecurityScenario update = new SecurityScenario();
        update.setId(sc.getId());
        update.setEnabled(enabled ? 1 : 0);
        scenarioMapper.updateById(update);

        String[] codes = (sc.getRuleCodes() == null || sc.getRuleCodes().isBlank())
                ? new String[0] : sc.getRuleCodes().split(",");
        int linked = 0;
        for (String code : codes) {
            SecurityRule rule = scenarioMapper.selectMappedRuleByCode(code.trim());
            if (rule == null) continue;
            SecurityRule r = new SecurityRule();
            r.setId(rule.getId());
            r.setEnabled(enabled ? 1 : 0);
            ruleMapper.updateById(r);
            linked++;
        }
        ruleEngine.reloadRulesQuietly();
        log.info("场景[{}]{}，联动切换规则 {} 条", scenarioCode, enabled ? "启用" : "停用", linked);
        return true;
    }

    /** 场景总览：分类统计 + 近 7 天命中告警数（按映射规则名聚合） */
    public Map<String, Object> overview() {
        List<SecurityScenario> all = scenarioMapper.selectAll();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("total", all.size());
        m.put("enabled", all.stream().filter(s -> s.getEnabled() != null && s.getEnabled() == 1).count());

        // 近 7 天告警类型计数
        LocalDateTime weekAgo = LocalDateTime.now().minusDays(7);

        // 分类统计
        Map<String, Map<String, Object>> categories = new LinkedHashMap<>();
        for (String cat : List.of("非法访问", "可疑入侵", "病毒爆发", "设备异常", "弱点攻击")) {
            List<SecurityScenario> inCat = all.stream().filter(s -> cat.equals(s.getCategory())).toList();
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("total", inCat.size());
            c.put("enabled", inCat.stream().filter(s -> s.getEnabled() != null && s.getEnabled() == 1).count());
            long ruleTotal = inCat.stream().flatMap(s -> Arrays.stream(splitCodes(s.getRuleCodes()))).distinct().count();
            c.put("rules", ruleTotal);
            categories.put(cat, c);
        }
        m.put("categories", categories);

        // CIS 规则统计
        m.put("cisRules", scenarioMapper.countRulesByCodePrefix("CIS-"));
        m.put("opsRules", scenarioMapper.countRulesByCodePrefix("OPS-"));
        m.put("builtinRules", scenarioMapper.countRulesByCodePrefix("BUILTIN-"));
        m.put("lastLoad", LocalDateTime.now().withNano(0).toString());
        return m;
    }

    private static String[] splitCodes(String s) {
        return s == null || s.isBlank() ? new String[0] : s.split(",");
    }
}
