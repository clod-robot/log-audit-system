package com.audit.threatintel;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * MITRE ATT&CK 企业战术映射（14 类）与规则分类到战术的推荐映射。
 *
 * <p>仅存战术级（Tactic）与代表技术（Technique），用于规则覆盖度统计与报表聚合；
 * 完整的 ATT&CK STIX 数据可后续通过情报源拉取，不在本类硬编码全部技术。</p>
 */
public final class AttackTactic {

    private AttackTactic() {
    }

    /** 战术编码 -> 中文名（顺序即报表展示顺序） */
    public static final Map<String, String> TACTICS = build();

    private static Map<String, String> build() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("Reconnaissance", "侦察");
        m.put("Resource-Development", "资源开发");
        m.put("Initial-Access", "初始访问");
        m.put("Execution", "执行");
        m.put("Persistence", "持久化");
        m.put("Privilege-Escalation", "权限提升");
        m.put("Defense-Evasion", "绕过防御");
        m.put("Credential-Access", "凭据访问");
        m.put("Discovery", "发现");
        m.put("Lateral-Movement", "横向移动");
        m.put("Collection", "收集");
        m.put("Command-and-Control", "命令与控制");
        m.put("Exfiltration", "数据外泄");
        m.put("Impact", "影响");
        return java.util.Collections.unmodifiableMap(m);
    }

    /** 规则分类 -> 推荐战术与技术 */
    public record Mapping(String tactic, String tacticName, String technique) {
    }

    private static final Map<String, Mapping> CATEGORY_MAP = buildCategoryMap();

    private static Map<String, Mapping> buildCategoryMap() {
        Map<String, Mapping> m = new HashMap<>();
        m.put("暴力破解", new Mapping("Credential-Access", "凭据访问", "T1110"));
        m.put("C&C通信", new Mapping("Command-and-Control", "命令与控制", "T1071"));
        m.put("账号异常", new Mapping("Initial-Access", "初始访问", "T1078"));
        m.put("权限提升", new Mapping("Privilege-Escalation", "权限提升", "T1068"));
        m.put("数据外泄", new Mapping("Exfiltration", "数据外泄", "T1041"));
        m.put("恶意代码", new Mapping("Execution", "执行", "T1204"));
        m.put("网络攻击", new Mapping("Impact", "影响", "T1499"));
        m.put("合规基线", new Mapping("Discovery", "发现", "T1082"));
        m.put("数据库审计", new Mapping("Collection", "收集", "T1005"));
        m.put("应用攻击", new Mapping("Initial-Access", "初始访问", "T1190"));
        return java.util.Collections.unmodifiableMap(m);
    }

    /** 按规则分类取映射；未知分类返回 null */
    public static Mapping of(String category) {
        if (category == null) return null;
        return CATEGORY_MAP.get(category.trim());
    }

    /** 校验战术编码是否合法 */
    public static boolean validTactic(String tactic) {
        return tactic != null && TACTICS.containsKey(tactic);
    }

    /** 战术中文名 */
    public static String name(String tactic) {
        return TACTICS.get(tactic);
    }
}
