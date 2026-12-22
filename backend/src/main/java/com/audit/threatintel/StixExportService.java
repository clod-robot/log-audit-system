package com.audit.threatintel;

import com.audit.entity.ThreatIoc;
import com.audit.mapper.ThreatIocMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * IOC → STIX 2.1 Bundle 只读导出（无网络 I/O、无外部依赖）。
 */
@Service
@RequiredArgsConstructor
public class StixExportService {

    private static final DateTimeFormatter TS = DateTimeFormatter.ISO_INSTANT;

    private final ThreatIocMapper iocMapper;

    public Map<String, Object> export(int limit) {
        List<ThreatIoc> iocs = iocMapper.selectAllEnabled();
        List<Map<String, Object>> objects = new ArrayList<>();
        if (iocs != null) {
            int cap = limit > 0 ? Math.min(limit, 10000) : 10000;
            for (ThreatIoc ioc : iocs) {
                if (objects.size() >= cap) break;
                Map<String, Object> indicator = toIndicator(ioc);
                if (indicator != null) objects.add(indicator);
            }
        }
        Map<String, Object> bundle = new LinkedHashMap<>();
        bundle.put("type", "bundle");
        bundle.put("id", "bundle--" + UUID.randomUUID());
        bundle.put("spec_version", "2.1");
        bundle.put("objects", objects);
        return bundle;
    }

    private Map<String, Object> toIndicator(ThreatIoc ioc) {
        String pattern = pattern(ioc.getIocType(), ioc.getIocValue());
        if (pattern == null) return null;
        UUID id = UUID.nameUUIDFromBytes(("ioc:" + ioc.getId() + ":" + ioc.getIocValue()).getBytes());
        String now = TS.format(Instant.now());
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "indicator");
        m.put("spec_version", "2.1");
        m.put("id", "indicator--" + id);
        m.put("created", now);
        m.put("modified", now);
        m.put("name", "IOC " + ioc.getIocType() + ": " + ioc.getIocValue());
        m.put("pattern", pattern);
        m.put("pattern_type", "stix");
        m.put("valid_from", now);
        if (ioc.getConfidence() != null) m.put("confidence", ioc.getConfidence());
        if (ioc.getTags() != null && !ioc.getTags().isBlank()) {
            m.put("labels", List.of(ioc.getTags().split("\\s*,\\s*")));
        }
        if (ioc.getAttackTactic() != null && !ioc.getAttackTactic().isBlank()) {
            m.put("kill_chain_phases", List.of(Map.of("kill_chain_name", "mitre-attack",
                    "phase_name", ioc.getAttackTactic().toLowerCase(Locale.ROOT).replace(" ", "-"))));
        }
        return m;
    }

    /** 只生成白名单 STIX 观察表达式，IOC 值中的单引号被转义，避免构造任意模式 */
    private String pattern(String type, String value) {
        if (type == null || value == null || value.isBlank()) return null;
        String v = value.trim().replace("\\", "\\\\").replace("'", "\\'");
        return switch (type.toLowerCase(Locale.ROOT)) {
            case "ip" -> value.contains(":") ? "[ipv6-addr:value = '" + v + "']" : "[ipv4-addr:value = '" + v + "']";
            case "domain" -> "[domain-name:value = '" + v + "']";
            case "url" -> "[url:value = '" + v + "']";
            case "md5" -> "[file:hashes.'MD5' = '" + v + "']";
            case "sha1" -> "[file:hashes.'SHA-1' = '" + v + "']";
            case "sha256" -> "[file:hashes.'SHA-256' = '" + v + "']";
            default -> null;
        };
    }
}
