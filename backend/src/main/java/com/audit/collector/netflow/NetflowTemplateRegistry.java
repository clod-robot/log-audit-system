package com.audit.collector.netflow;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * NetFlow v9 / IPFIX 模板缓存：key = 导出器 sourceId + 模板 ID。
 *
 * <p>模板由对端下发，解析端只读取字段 ID/长度并执行有界解析；未知模板一律丢弃并计数，
 * 绝不猜测字段布局。令牌桶式的容量上限防止伪造 sourceId/templateId 造成内存膨胀。</p>
 */
public final class NetflowTemplateRegistry {

    private static final int MAX_TEMPLATES = 4096;

    /** fieldId -> 字段字节长度（按模板声明顺序保存） */
    public record Template(int sourceId, int templateId, Map<Integer, Integer> fields) {
        public int recordLength() {
            int n = 0;
            for (int len : fields.values()) n += len;
            return n;
        }
    }

    private final ConcurrentHashMap<String, Template> templates = new ConcurrentHashMap<>();

    public void put(int sourceId, int templateId, Map<Integer, Integer> fields) {
        if (templates.size() >= MAX_TEMPLATES && !templates.containsKey(key(sourceId, templateId))) {
            return;
        }
        templates.put(key(sourceId, templateId),
                new Template(sourceId, templateId, new LinkedHashMap<>(fields)));
    }

    public Template get(int sourceId, int templateId) {
        return templates.get(key(sourceId, templateId));
    }

    public int size() {
        return templates.size();
    }

    public void clear() {
        templates.clear();
    }

    private static String key(int sourceId, int templateId) {
        return sourceId + ":" + templateId;
    }
}
