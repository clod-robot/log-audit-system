package com.audit.threatintel;

import com.audit.entity.ThreatIoc;
import com.audit.threatintel.matcher.IocMatcher;
import org.junit.jupiter.api.Test;

import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/** IOC 匹配引擎测试：精确 / 后缀 / 置信度 / 去重 / 快照隔离 */
class IocMatcherTest {

    private static ThreatIoc ioc(long id, String type, String value, int confidence) {
        ThreatIoc i = new ThreatIoc();
        i.setId(id);
        i.setIocType(type);
        i.setIocValue(value);
        i.setConfidence(confidence);
        i.setEnabled(1);
        return i;
    }

    private static Map<String, Set<String>> candidates(String type, String... values) {
        Map<String, Set<String>> m = new HashMap<>();
        m.put(type, new LinkedHashSet<>(Arrays.asList(values)));
        return m;
    }

    @Test
    void exactIpMatch() {
        IocMatcher matcher = new IocMatcher();
        matcher.refresh(List.of(ioc(1, "ip", "1.2.3.4", 90)), 70);
        List<IocMatcher.Match> hits = matcher.match(candidates("ip", "1.2.3.4", "9.9.9.9"));
        assertEquals(1, hits.size());
        assertEquals("1.2.3.4", hits.get(0).hitValue());
    }

    @Test
    void domainSuffixMatch() {
        IocMatcher matcher = new IocMatcher();
        matcher.refresh(List.of(ioc(2, "domain", "evil.com", 85)), 70);
        assertEquals(1, matcher.match(candidates("domain", "sub.evil.com")).size());
        assertEquals(0, matcher.match(candidates("domain", "notevil.com")).size());
        assertEquals(0, matcher.match(candidates("domain", "evil.com.cn")).size());
    }

    @Test
    void confidenceFilter() {
        IocMatcher matcher = new IocMatcher();
        matcher.refresh(List.of(ioc(3, "ip", "5.5.5.5", 40)), 70);
        assertEquals(0, matcher.match(candidates("ip", "5.5.5.5")).size());
    }

    @Test
    void urlHostMatchesDomainIoc() {
        IocMatcher matcher = new IocMatcher();
        matcher.refresh(List.of(ioc(4, "domain", "bad.actor.net", 80)), 70);
        List<IocMatcher.Match> hits = matcher.match(candidates("url", "http://bad.actor.net/payload"));
        assertEquals(1, hits.size());
    }

    @Test
    void deduplicatesSameIocAcrossCandidates() {
        IocMatcher matcher = new IocMatcher();
        matcher.refresh(List.of(ioc(5, "domain", "evil.com", 90)), 70);
        List<IocMatcher.Match> hits = matcher.match(candidates("domain", "a.evil.com", "b.evil.com"));
        assertEquals(1, hits.size(), "同一 IOC 应只命中一次");
    }

    @Test
    void refreshReplacesSnapshotAtomically() {
        IocMatcher matcher = new IocMatcher();
        matcher.refresh(List.of(ioc(6, "ip", "1.1.1.1", 90)), 70);
        assertEquals(1, matcher.size());
        matcher.refresh(Collections.emptyList(), 70);
        assertEquals(0, matcher.size());
        assertEquals(0, matcher.match(candidates("ip", "1.1.1.1")).size());
    }

    @Test
    void disabledIocIgnored() {
        IocMatcher matcher = new IocMatcher();
        ThreatIoc disabled = ioc(7, "ip", "2.2.2.2", 90);
        disabled.setEnabled(0);
        matcher.refresh(List.of(disabled), 70);
        assertEquals(0, matcher.match(candidates("ip", "2.2.2.2")).size());
    }
}
