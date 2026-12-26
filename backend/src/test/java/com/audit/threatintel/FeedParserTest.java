package com.audit.threatintel;

import com.audit.entity.ThreatIoc;
import com.audit.threatintel.parser.JsonFeedParser;
import com.audit.threatintel.parser.PlainListParser;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** 情报源解析器测试：纯文本黑名单 / CSV / OTX JSON / STIX pattern */
class FeedParserTest {

    private final PlainListParser plain = new PlainListParser();
    private final JsonFeedParser json = new JsonFeedParser();

    @Test
    void parsesPlainBlacklistWithComments() {
        String raw = "# Feodo tracker\n1.2.3.4\n\n5.6.7.8 # inline\n1.2.3.4\n";
        List<ThreatIoc> iocs = plain.parse(raw, "ip", "feodo");
        assertEquals(2, iocs.size(), "去重且忽略注释行");
        assertEquals("1.2.3.4", iocs.get(0).getIocValue());
        assertEquals("ip", iocs.get(0).getIocType());
        assertEquals("feodo", iocs.get(0).getSource());
    }

    @Test
    void parsesCsvFirstColumn() {
        String raw = "# header\nhttps://evil.com/malware,2026-01-01,malware\nhttps://bad.net/x,2026-01-02,phish\n";
        List<ThreatIoc> iocs = plain.parse(raw, "url", "urlhaus");
        assertEquals(2, iocs.size());
        assertEquals("url", iocs.get(0).getIocType());
    }

    @Test
    void parsesOtxJson() {
        String raw = "{\"results\":[{\"entries\":["
                + "{\"type\":\"ipv4\",\"ip\":\"9.8.7.6\"},"
                + "{\"type\":\"domain\",\"domain\":\"evil.com\"},"
                + "{\"type\":\"url\",\"url\":\"http://bad.net/x\"}"
                + "]}]}";
        List<ThreatIoc> iocs = json.parse(raw, "ip", "otx");
        assertEquals(3, iocs.size());
        assertTrue(iocs.stream().anyMatch(i -> "ip".equals(i.getIocType()) && "9.8.7.6".equals(i.getIocValue())));
        assertTrue(iocs.stream().anyMatch(i -> "domain".equals(i.getIocType())));
    }

    @Test
    void parsesStixPattern() {
        String raw = "{\"objects\":[{\"pattern\":\"[ipv4-addr:value = '1.2.3.4']\"},"
                + "{\"pattern\":\"[domain-name:value = 'evil.com']\"}]}";
        List<ThreatIoc> iocs = json.parse(raw, "ip", "stix");
        assertEquals(2, iocs.size());
        assertTrue(iocs.stream().anyMatch(i -> "ip".equals(i.getIocType()) && "1.2.3.4".equals(i.getIocValue())));
        assertTrue(iocs.stream().anyMatch(i -> "domain".equals(i.getIocType()) && "evil.com".equals(i.getIocValue())));
    }

    @Test
    void malformedJsonThrowsParseException() {
        assertThrows(FeedParseException.class, () -> json.parse("{not json", "ip", "x"));
        assertThrows(FeedParseException.class, () -> json.parse("{\"unexpected\":1}", "ip", "x"));
        assertThrows(FeedParseException.class, () -> json.parse("", "ip", "x"));
    }

    @Test
    void validEmptyStructureReturnsEmptyList() {
        assertTrue(json.parse("{\"results\":[]}", "ip", "x").isEmpty());
        assertTrue(json.parse("[]", "ip", "x").isEmpty());
    }

    @Test
    void genericStringArray() {
        String raw = "[\"1.2.3.4\",\"evil.com\",\"http://bad.net/x\"]";
        List<ThreatIoc> iocs = json.parse(raw, "ip", "custom");
        assertEquals(3, iocs.size());
    }
}
