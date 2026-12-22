package com.audit.threatintel;

import com.audit.entity.ThreatIoc;
import com.audit.mapper.ThreatIocMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.when;

/** STIX 2.1 只读导出：结构、spec_version 与白名单表达式。 */
@ExtendWith(MockitoExtension.class)
class StixExportServiceTest {

    @Mock
    private ThreatIocMapper iocMapper;

    @Test
    void exportsStixBundleWithWhitelistedPatterns() {
        ThreatIoc ip = new ThreatIoc();
        ip.setId(1L);
        ip.setIocType("ip");
        ip.setIocValue("203.0.113.77");
        ip.setConfidence(88);
        ip.setAttackTactic("Command-and-Control");
        ThreatIoc unknown = new ThreatIoc();
        unknown.setId(2L);
        unknown.setIocType("other");
        unknown.setIocValue("whatever");
        when(iocMapper.selectAllEnabled()).thenReturn(List.of(ip, unknown));

        Map<String, Object> bundle = new StixExportService(iocMapper).export(100);
        assertEquals("bundle", bundle.get("type"));
        assertEquals("2.1", bundle.get("spec_version"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> objects = (List<Map<String, Object>>) bundle.get("objects");
        assertEquals(1, objects.size(), "非白名单 IOC 类型不得导出");
        assertEquals("indicator", objects.get(0).get("type"));
        assertEquals("2.1", objects.get(0).get("spec_version"));
        assertEquals("[ipv4-addr:value = '203.0.113.77']", objects.get(0).get("pattern"));
        assertTrue(String.valueOf(objects.get(0).get("id")).startsWith("indicator--"));
    }
}
