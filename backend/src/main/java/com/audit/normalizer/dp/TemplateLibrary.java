package com.audit.normalizer.dp;

import com.audit.normalizer.core.DimensionDictionary;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.PriorityQueue;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 【模板方法 + 缓存】日志模板库
 *
 * <p>未识别日志在此学习成模板；后续同类日志通过 DP 对齐命中模板并抽取槽位字段。
 * 模板按 token 数量分桶，匹配时只扫描相邻桶，避免逐条全量对齐。
 * 容量有界（LRU 淘汰），防止未知日志洪峰导致内存膨胀。</p>
 */
public final class TemplateLibrary {

    private final int capacity;
    private final ConcurrentHashMap<String, LogTemplate> templates = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Integer, CopyOnWriteArrayList<LogTemplate>> bySize = new ConcurrentHashMap<>();
    /**
     * 固定词倒排索引：token(小写) -> 模板。
     * 只索引模板前 3 个固定词，既能把候选从「整桶」缩小到「同词模板」，又不会让索引无限膨胀。
     * 匹配时先走索引，再由大小桶兜底，保持原有召回。
     */
    private final ConcurrentHashMap<String, CopyOnWriteArrayList<LogTemplate>> byToken = new ConcurrentHashMap<>();
    private static final int INDEX_FIXED_TOKENS = 3;
    private final ConcurrentLinkedDeque<String> insertionOrder = new ConcurrentLinkedDeque<>();
    private final AtomicLong matched = new AtomicLong();
    private final AtomicLong learned = new AtomicLong();
    private final AtomicLong evicted = new AtomicLong();

    /** 单次匹配最多对齐的候选模板数 */
    private static final int MAX_CANDIDATES = 192;
    /** 命中阈值：固定词大量一致才认为同模板 */
    private static final double MATCH_THRESHOLD = 0.72;

    public TemplateLibrary(int capacity) {
        this.capacity = Math.max(64, capacity);
    }

    /** 匹配结果 */
    public record Match(LogTemplate template, double similarity, Map<String, Object> fields) {
    }

    /** 对齐并抽取字段；无匹配返回 null */
    public Match match(String raw) {
        List<String> tokens = SequenceAligner.tokenize(raw);
        if (tokens.size() < 3) {
            return null;
        }
        Match best = null;
        int scanned = 0;
        int size = tokens.size();
        Set<String> tested = new HashSet<>();

        // 1) 倒排索引优先：同固定词的模板先对齐，命中概率最高且候选量小
        for (int i = 0; i < Math.min(INDEX_FIXED_TOKENS, size) && scanned < MAX_CANDIDATES; i++) {
            List<LogTemplate> indexed = byToken.get(tokens.get(i).toLowerCase(Locale.ROOT));
            if (indexed == null) {
                continue;
            }
            for (LogTemplate template : indexed) {
                if (scanned >= MAX_CANDIDATES) {
                    break;
                }
                if (Math.abs(template.tokenList().size() - size) > 2 || !tested.add(template.id())) {
                    continue;
                }
                scanned++;
                best = compare(tokens, template, best);
            }
        }

        // 2) 大小桶兜底：覆盖以槽位开头的模板，保持原召回范围
        if (scanned < MAX_CANDIDATES) {
            outer:
            for (int candidateSize = size - 1; candidateSize <= size + 1; candidateSize++) {
                List<LogTemplate> bucket = bySize.get(candidateSize);
                if (bucket == null) {
                    continue;
                }
                for (LogTemplate template : bucket) {
                    if (++scanned > MAX_CANDIDATES) {
                        break outer;
                    }
                    if (!tested.add(template.id())) {
                        continue;
                    }
                    best = compare(tokens, template, best);
                }
            }
        }
        if (best != null) {
            best.template().touch();
            matched.incrementAndGet();
        }
        return best;
    }

    /** 对齐单个候选模板，返回更优的匹配（不命中则原样返回 best） */
    private Match compare(List<String> tokens, LogTemplate template, Match best) {
        SequenceAligner.Alignment alignment = SequenceAligner.align(tokens, template.tokenList());
        if (alignment.similarity() < MATCH_THRESHOLD) {
            return best;
        }
        Map<String, Object> fields = extract(tokens, alignment, template);
        if (fields == null) {
            return best;
        }
        if (best == null || alignment.similarity() > best.similarity()) {
            return new Match(template, alignment.similarity(), fields);
        }
        return best;
    }

    /** 学习模板（幂等：同 shape 只保留一份） */
    public synchronized LogTemplate learn(String raw) {
        List<String> tokens = SequenceAligner.tokenize(raw);
        if (tokens.size() < 3) {
            return null;
        }
        LogTemplate candidate = LogTemplate.build(tokens.toArray(new String[0]));
        LogTemplate existing = templates.get(candidate.id());
        if (existing != null) {
            existing.touch();
            return existing;
        }
        templates.put(candidate.id(), candidate);
        bySize.computeIfAbsent(tokens.size(), k -> new CopyOnWriteArrayList<>()).add(candidate);
        indexTokens(candidate);
        insertionOrder.addLast(candidate.id());
        learned.incrementAndGet();
        evict();
        return candidate;
    }

    private synchronized void evict() {
        while (templates.size() > capacity) {
            String oldestId = insertionOrder.pollFirst();
            if (oldestId == null) {
                break;
            }
            LogTemplate removed = templates.remove(oldestId);
            if (removed != null) {
                List<LogTemplate> bucket = bySize.get(removed.tokens().length);
                if (bucket != null) {
                    bucket.remove(removed);
                }
                unindexTokens(removed);
                evicted.incrementAndGet();
            }
        }
    }

    /** 把模板前 N 个固定词写入倒排索引 */
    private void indexTokens(LogTemplate template) {
        String[] tokens = template.tokens();
        boolean[] slots = template.slots();
        int limit = Math.min(INDEX_FIXED_TOKENS, tokens.length);
        for (int i = 0; i < limit; i++) {
            if (slots[i]) {
                continue;
            }
            byToken.computeIfAbsent(tokens[i].toLowerCase(Locale.ROOT), k -> new CopyOnWriteArrayList<>())
                    .add(template);
        }
    }

    /** 模板淘汰时同步移除倒排索引，避免索引指向已删除模板 */
    private void unindexTokens(LogTemplate template) {
        String[] tokens = template.tokens();
        boolean[] slots = template.slots();
        int limit = Math.min(INDEX_FIXED_TOKENS, tokens.length);
        for (int i = 0; i < limit; i++) {
            if (slots[i]) {
                continue;
            }
            List<LogTemplate> list = byToken.get(tokens[i].toLowerCase(Locale.ROOT));
            if (list != null) {
                list.remove(template);
            }
        }
    }

    /**
     * 校验固定词一致性并抽取槽位。
     * 固定词命中率低于 80% 视为伪匹配，避免把不同格式日志硬套模板。
     */
    private Map<String, Object> extract(List<String> rawTokens, SequenceAligner.Alignment alignment,
                                        LogTemplate template) {
        String[] tokens = template.tokens();
        boolean[] slots = template.slots();
        int fixedCount = 0;
        int fixedMatched = 0;
        for (int i = 0; i < rawTokens.size(); i++) {
            int j = alignment.templateIndex(i);
            if (j < 0 || slots[j]) {
                continue;
            }
            fixedCount++;
            if (rawTokens.get(i).equalsIgnoreCase(tokens[j])) {
                fixedMatched++;
            }
        }
        if (fixedCount > 0 && fixedMatched < fixedCount * 0.8) {
            return null;
        }

        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("template_id", template.id());
        int slotSeq = 0;
        for (int i = 0; i < rawTokens.size(); i++) {
            int j = alignment.templateIndex(i);
            if (j < 0 || !slots[j]) {
                continue;
            }
            String value = stripQuotes(rawTokens.get(i));
            if (value.isEmpty() || isPunct(value)) {
                continue;
            }
            slotSeq++;
            String key = inferKey(rawTokens, i);
            if (key == null) {
                key = typeName(SequenceAligner.typeOf(value)) + "_" + slotSeq;
            }
            fields.putIfAbsent(key, value);
        }
        return fields;
    }

    /** 槽位命名：优先取紧邻的 key=value / key:value 中的 key */
    private static String inferKey(List<String> tokens, int index) {
        String candidate = null;
        if (index >= 2) {
            String separator = tokens.get(index - 1);
            if ("=".equals(separator) || ":".equals(separator) || "=>".equals(separator)) {
                candidate = tokens.get(index - 2);
            }
        }
        if (candidate == null && index >= 1) {
            String previous = tokens.get(index - 1);
            int cut = Math.max(previous.lastIndexOf('='), previous.lastIndexOf(':'));
            if (cut > 0 && cut < previous.length() - 1) {
                candidate = previous.substring(cut + 1);
            } else if (cut == previous.length() - 1 && index >= 2) {
                candidate = tokens.get(index - 2);
            }
        }
        if (candidate == null) {
            return null;
        }
        StringBuilder cleaned = new StringBuilder(candidate.length());
        for (int i = 0; i < candidate.length(); i++) {
            char c = candidate.charAt(i);
            if (Character.isLetterOrDigit(c) || c == '_' || c == '.' || c == '-') {
                cleaned.append(c);
            }
        }
        if (cleaned.isEmpty() || Character.isDigit(cleaned.charAt(0))) {
            return null;
        }
        String canonical = DimensionDictionary.canonical(cleaned.toString());
        return canonical != null ? canonical : DimensionDictionary.normalizeKey(cleaned.toString());
    }

    private static String stripQuotes(String value) {
        if (value.length() >= 2) {
            char first = value.charAt(0);
            if ((first == '"' || first == '\'') && value.charAt(value.length() - 1) == first) {
                return value.substring(1, value.length() - 1);
            }
        }
        return value;
    }

    private static boolean isPunct(String value) {
        return value.length() == 1 && !Character.isLetterOrDigit(value.charAt(0));
    }

    private static String typeName(SequenceAligner.TokenType type) {
        return switch (type) {
            case IP -> "ip";
            case IPV6 -> "ipv6";
            case MAC -> "mac";
            case UUID -> "uuid";
            case HASH -> "hash";
            case NUMBER -> "num";
            case TIME -> "time";
            case URL -> "url";
            case EMAIL -> "email";
            case QUOTED -> "quoted";
            case WORD -> "word";
            case PUNCT -> "punct";
        };
    }

    public Map<String, Object> stats() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("capacity", capacity);
        result.put("templates", templates.size());
        result.put("matched", matched.get());
        result.put("learned", learned.get());
        result.put("evicted", evicted.get());
        // 只维护 Top10 小顶堆，避免每次统计都对全量模板排序
        PriorityQueue<LogTemplate> heap = new PriorityQueue<>(11, Comparator.comparingLong(LogTemplate::hits));
        for (LogTemplate t : templates.values()) {
            if (heap.size() < 10) {
                heap.offer(t);
            } else if (t.hits() > heap.peek().hits()) {
                heap.poll();
                heap.offer(t);
            }
        }
        List<LogTemplate> topTemplates = new ArrayList<>(heap);
        topTemplates.sort(Comparator.comparingLong(LogTemplate::hits).reversed());
        List<Map<String, Object>> top = topTemplates.stream()
                .map(t -> {
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("id", t.id());
                    item.put("hits", t.hits());
                    item.put("slots", t.slotCount());
                    item.put("shape", t.shape().replace('\u0001', ' ').trim());
                    return item;
                })
                .toList();
        result.put("top", top == null ? new ArrayList<>() : top);
        return result;
    }
}
