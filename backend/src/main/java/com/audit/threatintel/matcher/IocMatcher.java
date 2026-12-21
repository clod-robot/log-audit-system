package com.audit.threatintel.matcher;

import com.audit.entity.ThreatIoc;
import com.audit.threatintel.IocNormalizer;

import java.util.*;

/**
 * IOC 匹配引擎：从内存快照做 O(1) 精确匹配 + O(k) 域名后缀匹配，避免每条日志查库。
 *
 * <p>线程安全：快照用 volatile 不可变引用整体替换（copy-on-write），
 * 匹配线程只读，刷新线程整体发布新快照，无锁且无部分可见状态。</p>
 *
 * <p>匹配输入是归一化后的候选值集合（ip / domain / url host / hash），
 * 输出命中的 IOC 列表，附带命中值与命中字段由调用方回填。</p>
 */
public final class IocMatcher {

    /** 匹配结果 */
    public record Match(ThreatIoc ioc, String hitValue) {
    }

    /** 不可变快照 */
    private static final class Snapshot {
        final Map<String, ThreatIoc> exact = new HashMap<>();
        final Map<String, List<ThreatIoc>> domains = new HashMap<>();
        final int minConfidence;

        Snapshot(Collection<ThreatIoc> iocs, int minConfidence) {
            this.minConfidence = minConfidence;
            for (ThreatIoc i : iocs) {
                if (i == null || i.getEnabled() == null || i.getEnabled() != 1
                        || i.getIocType() == null || i.getIocValue() == null) continue;
                if (i.getConfidence() != null && i.getConfidence() < minConfidence) continue;
                String type = i.getIocType().toLowerCase(Locale.ROOT);
                String value = IocNormalizer.normalize(i.getIocValue());
                if (value == null || value.isEmpty()) continue;
                if ("domain".equals(type)) {
                    domains.computeIfAbsent(value, k -> new ArrayList<>()).add(i);
                } else {
                    exact.put(type + "|" + value, i);
                }
            }
        }
    }

    private volatile Snapshot snapshot = new Snapshot(Collections.emptyList(), 0);

    /** 整体替换快照（刷新线程调用） */
    public void refresh(Collection<ThreatIoc> iocs, int minConfidence) {
        this.snapshot = new Snapshot(iocs, minConfidence);
    }

    public int size() {
        Snapshot s = snapshot;
        return s.exact.size() + s.domains.size();
    }

    /**
     * 按候选值匹配，返回所有命中的 IOC（去重，每个 IOC 只记一次）。
     *
     * @param candidates 归一化后的候选值：key=类型(ip/domain/md5/sha256)，value=值集合
     */
    public List<Match> match(Map<String, Set<String>> candidates) {
        Snapshot s = snapshot;
        if (s.exact.isEmpty() && s.domains.isEmpty()) return Collections.emptyList();
        List<Match> out = new ArrayList<>();
        Set<Long> seenIocId = new HashSet<>();

        // 1) 精确匹配
        for (Map.Entry<String, Set<String>> e : candidates.entrySet()) {
            String type = e.getKey() == null ? "" : e.getKey().toLowerCase(Locale.ROOT);
            for (String raw : e.getValue()) {
                String v = IocNormalizer.normalize(raw);
                if (v == null || v.isEmpty()) continue;
                ThreatIoc hit = s.exact.get(type + "|" + v);
                if (hit != null && seenIocId.add(idOf(hit))) {
                    out.add(new Match(hit, v));
                }
                // url 类型：同时用其 host 做 domain 精确匹配
                if ("url".equals(type)) {
                    String host = IocNormalizer.hostFromUrl(v);
                    if (host != null) {
                        ThreatIoc hostHit = s.exact.get("domain|" + host);
                        if (hostHit != null && seenIocId.add(idOf(hostHit))) {
                            out.add(new Match(hostHit, host));
                        }
                        addDomainMatches(s, host, out, seenIocId);
                    }
                }
            }
        }

        // 2) 域名后缀匹配（仅对 domain 类型候选）
        Set<String> domains = candidates.get("domain");
        if (domains != null) {
            for (String raw : domains) {
                addDomainMatches(s, raw, out, seenIocId);
            }
        }
        return out;
    }

    private void addDomainMatches(Snapshot s, String host, List<Match> out, Set<Long> seen) {
        String h = IocNormalizer.normalizeDomain(host);
        if (h == null || h.isEmpty()) return;
        for (Map.Entry<String, List<ThreatIoc>> e : s.domains.entrySet()) {
            String d = e.getKey();
            if (h.equals(d) || h.endsWith("." + d)) {
                for (ThreatIoc ioc : e.getValue()) {
                    if (seen.add(idOf(ioc))) out.add(new Match(ioc, h));
                }
            }
        }
    }

    /** 用 id 去重；若 id 为 null（如单测构造对象）退化为 object 身份 */
    private long idOf(ThreatIoc ioc) {
        return ioc.getId() == null ? System.identityHashCode(ioc) : ioc.getId();
    }
}
