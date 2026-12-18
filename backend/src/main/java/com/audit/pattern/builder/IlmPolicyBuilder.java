package com.audit.pattern.builder;

import com.audit.config.StorageTierProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 【建造者模式】Elasticsearch ILM 生命周期策略构建器
 *
 * 链式构建：hot(SSD 1天) -> warm(低频30天) -> cold/frozen(可搜索快照) -> archive -> delete
 * 全程自动流转，无需人工干预。
 */
@RequiredArgsConstructor
@Component
public class IlmPolicyBuilder {

    private final StorageTierProperties properties;

    public IlmPolicy create() {
        return new IlmPolicy();
    }

    /** ILM 策略对象 */
    public static class IlmPolicy {
        private final Map<String, Object> policy = new LinkedHashMap<>();
        private final Map<String, Object> phases = new LinkedHashMap<>();

        /** 热层：SSD，rollover 1 天 */
        public IlmPolicy hot(int days, int replicas) {
            phases.put("hot", Map.of("min_age", "0ms", "actions",
                    Map.of("rollover", Map.of("max_age", days + "d"),
                           "allocate", Map.of("number_of_replicas", replicas,
                                              "include", Map.of("_tier", "data_hot")))));
            return this;
        }

        /** 温层：30 天，降低副本 */
        public IlmPolicy warm(int days, int replicas) {
            phases.put("warm", Map.of("min_age", days + "d", "actions",
                    Map.of("allocate", Map.of("number_of_replicas", replicas,
                                              "include", Map.of("_tier", "data_warm")))));
            return this;
        }

        /** 冷层：冻结 + 可搜索快照（成本降至 1/16） */
        public IlmPolicy cold(int days, String repository, String snapshot) {
            Map<String, Object> actions = new LinkedHashMap<>();
            actions.put("allocate", Map.of("number_of_replicas", 0,
                    "include", Map.of("_tier", "data_cold")));
            actions.put("searchable_snapshot", Map.of(
                    "snapshot_repository", repository,
                    "force_merge_index", true));
            phases.put("cold", Map.of("min_age", days + "d", "actions", actions));
            return this;
        }

        /** 归档/删除：按保留策略到期删除 */
        public IlmPolicy delete(int days) {
            phases.put("delete", Map.of("min_age", days + "d",
                    "actions", Map.of("delete", Map.of())));
            return this;
        }

        public String build() {
            policy.put("policy", Map.of("phases", phases));
            return toJson(policy);
        }

        /** 简易 JSON 序列化（生产用 Jackson） */
        private String toJson(Object o) {
            if (o instanceof Map<?, ?> m) {
                StringBuilder sb = new StringBuilder("{");
                boolean first = true;
                for (Map.Entry<?, ?> e : m.entrySet()) {
                    if (!first) sb.append(",");
                    first = false;
                    sb.append("\"").append(e.getKey()).append("\":");
                    sb.append(toJson(e.getValue()));
                }
                return sb.append("}").toString();
            }
            if (o instanceof Number || o instanceof Boolean) return String.valueOf(o);
            return "\"" + o + "\"";
        }
    }
}
