package com.audit.threatintel.parser;

import com.audit.entity.ThreatIoc;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** MISP 事件与 TAXII/STIX Bundle 的纯解析测试（不发起网络请求）。 */
class ExternalFeedParserTest {

    @Test
    void parsesMispAttributes() {
        String raw = "{\"Event\":{\"threat_level_id\":1,\"Attribute\":["
                + "{\"type\":\"ip-dst\",\"value\":\"203.0.113.77\",\"category\":\"Network activity\"},"
                + "{\"type\":\"domain\",\"value\":\"Example.COM\"},"
                + "{\"type\":\"sha256\",\"value\":\"ABCDEF\"}]}}";
        List<ThreatIoc> iocs = new MispFeedParser().parse(raw, null, "misp");
        assertEquals(3, iocs.size());
        assertEquals("ip", iocs.get(0).getIocType());
        assertEquals("203.0.113.77", iocs.get(0).getIocValue());
        assertEquals(90, iocs.get(0).getConfidence());
        assertEquals("domain", iocs.get(1).getIocType());
        assertEquals("example.com", iocs.get(1).getIocValue());
        assertEquals("sha256", iocs.get(2).getIocType());
    }

    @Test
    void parsesTaxiiStixIndicators() {
        String raw = "{\"type\":\"bundle\",\"spec_version\":\"2.1\",\"objects\":["
                + "{\"type\":\"indicator\",\"pattern\":\"[ipv4-addr:value = '198.51.100.8']\",\"confidence\":85},"
                + "{\"type\":\"indicator\",\"pattern\":\"[domain-name:value = 'evil.example']\"},"
                + "{\"type\":\"relationship\",\"relationship_type\":\"related-to\"}]}";
        List<ThreatIoc> iocs = new TaxiiFeedParser().parse(raw, null, "taxii");
        assertEquals(2, iocs.size());
        assertEquals("ip", iocs.get(0).getIocType());
        assertEquals("198.51.100.8", iocs.get(0).getIocValue());
        assertEquals(85, iocs.get(0).getConfidence());
        assertEquals("domain", iocs.get(1).getIocType());
    }

    @Test
    void malformedOrUnexpectedStructureThrowsParseException() {
        assertThrows(com.audit.threatintel.FeedParseException.class,
                () -> new MispFeedParser().parse("not json", null, "misp"));
        assertThrows(com.audit.threatintel.FeedParseException.class,
                () -> new MispFeedParser().parse("{}", null, "misp"));
        assertThrows(com.audit.threatintel.FeedParseException.class,
                () -> new TaxiiFeedParser().parse("{}", null, "taxii"));
        assertThrows(com.audit.threatintel.FeedParseException.class,
                () -> new TaxiiFeedParser().parse("not json", null, "taxii"));
    }

    @Test
    void validEmptyStructuresReturnEmptyList() {
        assertTrue(new MispFeedParser().parse("{\"Event\":{\"Attribute\":[]}}", null, "misp").isEmpty());
        assertTrue(new TaxiiFeedParser().parse("{\"objects\":[]}", null, "taxii").isEmpty());
    }

    @Test
    void parsesMispResponseArray() {
        String raw = "{\"response\":[{\"Event\":{\"threat_level_id\":2,\"Attribute\":["
                + "{\"type\":\"ip-dst\",\"value\":\"198.51.100.9\"}]}}]}";
        List<ThreatIoc> iocs = new MispFeedParser().parse(raw, null, "misp");
        assertEquals(1, iocs.size());
        assertEquals("198.51.100.9", iocs.get(0).getIocValue());
        assertEquals(80, iocs.get(0).getConfidence());
    }
}
