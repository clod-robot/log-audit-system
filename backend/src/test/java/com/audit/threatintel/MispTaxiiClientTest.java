package com.audit.threatintel;

import com.audit.collector.cloud.CloudSecretCipher;
import com.audit.config.ThreatIntelProperties;
import com.audit.entity.ThreatIoc;
import com.audit.security.SsrfSafeHttpClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** FUN-01：MISP/TAXII 分页拉取、游标循环终止、上限截断与字节保护。 */
class MispTaxiiClientTest {

    private static final String BASE = "https://intel.example.com/feed";

    private ThreatIntelProperties props;
    private ThreatIntelService service;
    private CloudSecretCipher cipher;
    private MispTaxiiClient client;

    @BeforeEach
    void setUp() {
        props = new ThreatIntelProperties();
        props.setMispEnabled(true);
        props.setMispUrl(BASE);
        props.setTaxiiEnabled(true);
        props.setTaxiiUrl(BASE);
        service = mock(ThreatIntelService.class);
        cipher = mock(CloudSecretCipher.class);
        when(service.importParsedIocs(anyList(), any())).thenAnswer(inv -> ((List<?>) inv.getArgument(0)).size());
        client = new MispTaxiiClient(props, service, cipher);
    }

    private static SsrfSafeHttpClient.HttpResult ok(String body) {
        return new SsrfSafeHttpClient.HttpResult(200, body);
    }

    private static String taxiiPage(boolean more, String next, String... patterns) {
        StringBuilder objs = new StringBuilder();
        for (String p : patterns) {
            if (objs.length() > 0) objs.append(',');
            objs.append("{\"type\":\"indicator\",\"pattern\":\"").append(p).append("\"}");
        }
        return "{\"type\":\"bundle\",\"more\":" + more
                + (next == null ? "" : ",\"next\":\"" + next + "\"")
                + ",\"objects\":[" + objs + "]}";
    }

    @Test
    @SuppressWarnings("unchecked")
    void taxiiFollowsNextCursorAcrossPages() {
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(argThat((String u) -> BASE.equals(u)),
                            anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok(taxiiPage(true, "cursor2", "[ipv4-addr:value = '1.1.1.1']")));
            http.when(() -> SsrfSafeHttpClient.request(argThat((String u) -> u != null && u.contains("next=cursor2")),
                            anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok(taxiiPage(false, null, "[domain-name:value = 'evil.example']")));

            assertEquals(2, client.pullTaxii());

            ArgumentCaptor<String> urls = ArgumentCaptor.forClass(String.class);
            http.verify(() -> SsrfSafeHttpClient.request(urls.capture(), anyString(), any(), any(), anyInt(), anyInt()),
                    times(2));
            assertTrue(urls.getAllValues().get(1).contains("next=cursor2"));
            ArgumentCaptor<List<ThreatIoc>> cap = ArgumentCaptor.forClass(List.class);
            verify(service).importParsedIocs(cap.capture(), isNull());
            assertEquals(2, cap.getValue().size());
            // 每页都显式传入单页字节上限（8MB 默认）
            http.verify(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(),
                    eq(props.getMaxFeedPageBytes())), times(2));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void taxiiDuplicateCursorStopsLoop() {
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok(taxiiPage(true, "same", "[ipv4-addr:value = '1.1.1.1']")));

            assertEquals(2, client.pullTaxii());
            http.verify(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()),
                    times(2));
            verify(service).importParsedIocs(anyList(), isNull());
        }
    }

    @Test
    void taxiiStopsAtMaxPagesAndMarksTruncated() {
        props.setMaxFeedPages(2);
        AtomicInteger seq = new AtomicInteger();
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenAnswer(inv -> ok(taxiiPage(true, "c" + seq.incrementAndGet(),
                            "[ipv4-addr:value = '1.1.1.1']")));

            assertEquals(2, client.pullTaxii());
            http.verify(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()),
                    times(2));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void taxiiTruncatesWhenIocLimitReached() {
        props.setMaxIocsPerPull(1);
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok(taxiiPage(true, "c2",
                            "[ipv4-addr:value = '1.1.1.1']",
                            "[ipv4-addr:value = '2.2.2.2']")));

            assertEquals(1, client.pullTaxii());
            // 达到 IOC 上限后不再请求下一页
            http.verify(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()),
                    times(1));
            ArgumentCaptor<List<ThreatIoc>> cap = ArgumentCaptor.forClass(List.class);
            verify(service).importParsedIocs(cap.capture(), isNull());
            assertEquals(1, cap.getValue().size());
        }
    }

    @Test
    void taxiiTotalBytesLimitStopsFurtherPages() {
        props.setMaxFeedTotalBytes(10);
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok(taxiiPage(true, "c2", "[ipv4-addr:value = '1.1.1.1']")));

            assertEquals(0, client.pullTaxii());
            http.verify(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()),
                    times(1));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void mispPagesByPageAndLimitUntilShortPage() {
        props.setMispPageSize(2);
        String page1 = "{\"Event\":{\"threat_level_id\":2,\"Attribute\":["
                + "{\"type\":\"ip-dst\",\"value\":\"1.1.1.1\"},{\"type\":\"domain\",\"value\":\"a.example\"}]}}";
        String page2 = "{\"Event\":{\"threat_level_id\":2,\"Attribute\":["
                + "{\"type\":\"ip-dst\",\"value\":\"2.2.2.2\"}]}}";
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(argThat((String u) -> u != null && u.contains("page=1")),
                            anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok(page1));
            http.when(() -> SsrfSafeHttpClient.request(argThat((String u) -> u != null && u.contains("page=2")),
                            anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok(page2));

            assertEquals(3, client.pullMisp());

            ArgumentCaptor<String> urls = ArgumentCaptor.forClass(String.class);
            http.verify(() -> SsrfSafeHttpClient.request(urls.capture(), anyString(), any(), any(), anyInt(), anyInt()),
                    times(2));
            assertTrue(urls.getAllValues().get(0).contains("page=1"));
            assertTrue(urls.getAllValues().get(0).contains("limit=2"));
            assertTrue(urls.getAllValues().get(1).contains("page=2"));
            ArgumentCaptor<List<ThreatIoc>> cap = ArgumentCaptor.forClass(List.class);
            verify(service).importParsedIocs(cap.capture(), isNull());
            assertEquals(3, cap.getValue().size());
        }
    }

    @Test
    void mispStopsAtMaxPagesWhenServerAlwaysReturnsFullPage() {
        props.setMispPageSize(1);
        props.setMaxFeedPages(2);
        String full = "{\"Event\":{\"Attribute\":[{\"type\":\"ip-dst\",\"value\":\"1.1.1.1\"}]}}";
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok(full));

            assertEquals(2, client.pullMisp());
            http.verify(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()),
                    times(2));
        }
    }

    @Test
    void mispHttpErrorThrowsAndDoesNotImport() {
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(new SsrfSafeHttpClient.HttpResult(500, "err"));

            assertThrows(IllegalStateException.class, () -> client.pullMisp());
            verify(service, never()).importParsedIocs(anyList(), any());
        }
    }
}
