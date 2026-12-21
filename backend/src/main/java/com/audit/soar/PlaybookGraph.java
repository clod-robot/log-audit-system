package com.audit.soar;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * SOAR 剧本 DAG 定义（存 soar_playbook.graph_json）。
 *
 * <pre>
 * {
 *   "start": "check",
 *   "nodes": [
 *     {"key":"check","type":"CONDITION","name":"是否高危","config":{"branches":[{"expr":"threatLevel >= 4","next":"block"}]},"next":"notify"},
 *     {"key":"block","type":"ACTION","config":{"actionId": 1},"next":"notify","nextOnFailure":"note",
 *      "retry":{"max":2,"intervalSeconds":1},"timeoutSeconds":10,
 *      "compensate":{"actionType":"WEBHOOK","url":"https://...","bodyTemplate":"..."}},
 *     {"key":"note","type":"ACTION","config":{"actionType":"NOTIFY","params":{"recipient":"soc"}}}
 *   ]
 * }
 * </pre>
 *
 * 节点类型：CONDITION 条件 / ACTION 动作 / APPROVAL 人工审批 / WAIT 等待 / PARALLEL 并行 / SUBPLAYBOOK 子流程。
 * 每个节点 next（成功后去向，空=结束）、nextOnFailure（失败分支，空=失败终止并回滚补偿）可选。
 */
public class PlaybookGraph {

    public static final Set<String> NODE_TYPES = Set.of(
            "CONDITION", "ACTION", "APPROVAL", "WAIT", "PARALLEL", "SUBPLAYBOOK");
    public static final int MAX_NODES = 100;
    public static final int MAX_BRANCHES = 10;

    private static final ObjectMapper MAPPER = new ObjectMapper();

    public String start;
    public Map<String, Node> nodes = new LinkedHashMap<>();

    public Node node(String key) {
        return key == null ? null : nodes.get(key);
    }

    public static class Node {
        public String key;
        public String type;
        public String name;
        public Map<String, Object> config = new LinkedHashMap<>();
        /** 成功后去向，空=结束 */
        public String next;
        /** 失败分支，空=失败终止 */
        public String nextOnFailure;
        public Integer retryMax;
        public Integer retryIntervalSeconds;
        public Integer timeoutSeconds;
        /** 补偿动作定义（仅 ACTION 节点可用） */
        public Map<String, Object> compensate;
        /** CONDITION 分支（按顺序匹配，全部不命中走 next） */
        public List<Branch> branches = new ArrayList<>();

        public String cfgString(String k) {
            Object v = config.get(k);
            return v == null ? null : String.valueOf(v);
        }

        public Integer cfgInt(String k) {
            return toInt(config.get(k));
        }

        public List<String> cfgStringList(String k) {
            Object v = config.get(k);
            List<String> out = new ArrayList<>();
            if (v instanceof List<?> list) {
                for (Object o : list) {
                    if (o != null) {
                        out.add(String.valueOf(o));
                    }
                }
            }
            return out;
        }

        public boolean hasCompensate() {
            return compensate != null && !compensate.isEmpty();
        }
    }

    public static class Branch {
        public String expr;
        public String next;
    }

    public static int toInt(Object v) {
        if (v == null) {
            return -1;
        }
        if (v instanceof Number n) {
            return (int) Math.floor(n.doubleValue());
        }
        try {
            return (int) Math.floor(Double.parseDouble(String.valueOf(v).trim()));
        } catch (Exception e) {
            return -1;
        }
    }

    /** 解析 JSON 为图结构（结构/类型错误抛 IllegalArgumentException，语义校验见 PlaybookValidator） */
    public static PlaybookGraph parse(String json) {
        if (json == null || json.isBlank()) {
            throw new IllegalArgumentException("剧本 DAG 定义不能为空");
        }
        if (json.length() > 200_000) {
            throw new IllegalArgumentException("剧本 DAG 定义过大（上限 200KB）");
        }
        JsonNode root;
        try {
            root = MAPPER.readTree(json);
        } catch (Exception e) {
            throw new IllegalArgumentException("剧本 DAG 不是合法 JSON");
        }
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("剧本 DAG 顶层必须是 JSON 对象（含 start 与 nodes）");
        }
        PlaybookGraph g = new PlaybookGraph();
        g.start = text(root.get("start"));
        JsonNode nodesNode = root.get("nodes");
        if (nodesNode == null || !nodesNode.isArray() || nodesNode.isEmpty()) {
            throw new IllegalArgumentException("剧本至少需要一个节点（nodes 非空数组）");
        }
        if (nodesNode.size() > MAX_NODES) {
            throw new IllegalArgumentException("剧本节点数超过上限 " + MAX_NODES);
        }
        for (int i = 0; i < nodesNode.size(); i++) {
            JsonNode n = nodesNode.get(i);
            if (n == null || !n.isObject()) {
                throw new IllegalArgumentException("第 " + (i + 1) + " 个节点不是 JSON 对象");
            }
            Node node = new Node();
            node.key = text(n.get("key"));
            if (node.key == null || node.key.isBlank()) {
                throw new IllegalArgumentException("第 " + (i + 1) + " 个节点缺少 key");
            }
            if (!node.key.matches("[A-Za-z][A-Za-z0-9_-]{0,47}")) {
                throw new IllegalArgumentException("节点 key 非法（字母开头，仅字母数字下划线中划线，≤48）: " + node.key);
            }
            if (g.nodes.containsKey(node.key)) {
                throw new IllegalArgumentException("节点 key 重复: " + node.key);
            }
            String type = text(n.get("type"));
            node.type = type == null ? "" : type.trim().toUpperCase();
            if (!NODE_TYPES.contains(node.type)) {
                throw new IllegalArgumentException("节点 " + node.key + " 类型非法（仅支持 " + NODE_TYPES + "）: " + type);
            }
            String name = text(n.get("name"));
            node.name = name == null || name.isBlank() ? node.key : (name.length() > 128 ? name.substring(0, 128) : name);
            JsonNode cfg = n.get("config");
            if (cfg != null && !cfg.isNull()) {
                if (!cfg.isObject()) {
                    throw new IllegalArgumentException("节点 " + node.key + " 的 config 必须是对象");
                }
                node.config = MAPPER.convertValue(cfg, new TypeReference<LinkedHashMap<String, Object>>() {
                });
            }
            node.next = blankToNull(text(n.get("next")));
            node.nextOnFailure = blankToNull(text(n.get("nextOnFailure")));
            JsonNode retry = n.get("retry");
            if (retry != null && !retry.isNull()) {
                if (!retry.isObject()) {
                    throw new IllegalArgumentException("节点 " + node.key + " 的 retry 必须是对象 {max, intervalSeconds}");
                }
                node.retryMax = toInt(MAPPER.convertValue(retry.get("max"), Object.class));
                if (retry.get("max") == null) {
                    node.retryMax = 0;
                }
                node.retryIntervalSeconds = retry.get("intervalSeconds") == null ? 0
                        : toInt(MAPPER.convertValue(retry.get("intervalSeconds"), Object.class));
            }
            if (n.get("timeoutSeconds") != null && !n.get("timeoutSeconds").isNull()) {
                node.timeoutSeconds = toInt(MAPPER.convertValue(n.get("timeoutSeconds"), Object.class));
            }
            JsonNode comp = n.get("compensate");
            if (comp != null && !comp.isNull()) {
                if (!comp.isObject()) {
                    throw new IllegalArgumentException("节点 " + node.key + " 的 compensate 必须是动作对象");
                }
                node.compensate = MAPPER.convertValue(comp, new TypeReference<LinkedHashMap<String, Object>>() {
                });
            }
            if ("CONDITION".equals(node.type)) {
                Object branches = node.config.get("branches");
                if (branches instanceof List<?> list) {
                    if (list.size() > MAX_BRANCHES) {
                        throw new IllegalArgumentException("节点 " + node.key + " 条件分支超过上限 " + MAX_BRANCHES);
                    }
                    for (Object o : list) {
                        if (!(o instanceof Map<?, ?> m)) {
                            throw new IllegalArgumentException("节点 " + node.key + " 的 branches 元素必须是 {expr, next}");
                        }
                        Branch b = new Branch();
                        b.expr = m.get("expr") == null ? null : String.valueOf(m.get("expr"));
                        b.next = blankToNull(m.get("next") == null ? null : String.valueOf(m.get("next")));
                        node.branches.add(b);
                    }
                }
            }
            g.nodes.put(node.key, node);
        }
        return g;
    }

    private static String text(JsonNode n) {
        return n == null || n.isNull() ? null : n.asText();
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }

    public static ObjectMapper mapper() {
        return MAPPER;
    }
}
