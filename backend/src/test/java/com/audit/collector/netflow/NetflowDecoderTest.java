package com.audit.collector.netflow;

import com.audit.collector.model.NormalizedLogEvent;
import com.audit.concurrent.MetricsCollector;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** NetFlow v5/v9/IPFIX 报文解析、模板缓存、并发安全与异常丢弃计数。 */
class NetflowDecoderTest {

    private static ByteBuffer buffer(int bytes) {
        return ByteBuffer.allocate(bytes).order(ByteOrder.BIG_ENDIAN);
    }

    private static void ip(ByteBuffer b, int a, int c, int d, int e) {
        b.put((byte) a).put((byte) c).put((byte) d).put((byte) e);
    }

    private static byte[] v5Packet() {
        ByteBuffer b = buffer(24 + 48);
        b.putShort((short) 5).putShort((short) 1).putInt(1000).putInt(1_700_000_000)
                .putInt(0).putInt(1).put((byte) 0).put((byte) 0).putShort((short) 0);
        ip(b, 192, 168, 1, 1);
        ip(b, 10, 0, 0, 1);
        ip(b, 0, 0, 0, 0);
        b.putShort((short) 1).putShort((short) 2).putInt(10).putInt(1000)
                .putInt(800).putInt(900).putShort((short) 1234).putShort((short) 443)
                .put((byte) 0).put((byte) 0x18).put((byte) 6).put((byte) 0)
                .putShort((short) 1).putShort((short) 2)
                .put((byte) 24).put((byte) 24).putShort((short) 0);
        return b.array();
    }

    private static byte[] v9Packet() {
        ByteBuffer b = buffer(20 + 40 + 29);
        b.putShort((short) 9).putShort((short) 1).putInt(1000).putInt(1_700_000_000)
                .putInt(1).putInt(7); // sourceId=7
        b.putShort((short) 0).putShort((short) 40);
        b.putShort((short) 256).putShort((short) 8);
        b.putShort((short) 8).putShort((short) 4);   // src ip
        b.putShort((short) 12).putShort((short) 4);  // dst ip
        b.putShort((short) 7).putShort((short) 2);   // src port
        b.putShort((short) 11).putShort((short) 2);  // dst port
        b.putShort((short) 4).putShort((short) 1);   // protocol
        b.putShort((short) 2).putShort((short) 4);   // packets
        b.putShort((short) 1).putShort((short) 4);   // bytes
        b.putShort((short) 22).putShort((short) 4);  // first switched
        b.putShort((short) 256).putShort((short) 29);
        ip(b, 203, 0, 113, 1);
        ip(b, 198, 51, 100, 2);
        b.putShort((short) 5555).putShort((short) 80).put((byte) 6)
                .putInt(3).putInt(300).putInt(800);
        return b.array();
    }

    private static byte[] ipfixPacket() {
        ByteBuffer b = buffer(16 + 28 + 24);
        b.putShort((short) 10).putShort((short) 68).putInt(1_700_000_000).putInt(1).putInt(9);
        b.putShort((short) 2).putShort((short) 28);
        b.putShort((short) 256).putShort((short) 5);
        b.putShort((short) 8).putShort((short) 4);
        b.putShort((short) 12).putShort((short) 4);
        b.putShort((short) 7).putShort((short) 2);
        b.putShort((short) 11).putShort((short) 2);
        b.putShort((short) 1).putShort((short) 8);
        b.putShort((short) 256).putShort((short) 24);
        ip(b, 172, 16, 0, 1);
        ip(b, 172, 16, 0, 2);
        b.putShort((short) 12345).putShort((short) 443).putLong(9999L);
        return b.array();
    }

    @Test
    void decodesV5Record() {
        ByteBuffer b = buffer(24 + 48);
        b.putShort((short) 5).putShort((short) 1).putInt(1000).putInt(1_700_000_000)
                .putInt(0).putInt(1).put((byte) 0).put((byte) 0).putShort((short) 0);
        ip(b, 192, 168, 1, 1);
        ip(b, 10, 0, 0, 1);
        ip(b, 0, 0, 0, 0);
        b.putShort((short) 1).putShort((short) 2).putInt(10).putInt(1000)
                .putInt(800).putInt(900).putShort((short) 1234).putShort((short) 443)
                .put((byte) 0).put((byte) 0x18).put((byte) 6).put((byte) 0)
                .putShort((short) 1).putShort((short) 2)
                .put((byte) 24).put((byte) 24).putShort((short) 0);

        List<NormalizedLogEvent> rows = new NetflowDecoder(new NetflowTemplateRegistry(), null)
                .decode(b.array(), "192.168.1.2");
        assertEquals(1, rows.size());
        NormalizedLogEvent e = rows.get(0);
        assertEquals("192.168.1.1", e.getSourceIp());
        assertEquals("10.0.0.1", e.getDestIp());
        assertEquals(1234, e.getSourcePort());
        assertEquals(443, e.getDestPort());
        assertEquals("TCP", e.getProtocol());
        assertEquals(10L, e.getAttributes().get("packets"));
        assertEquals(1000L, e.getAttributes().get("bytes"));
        assertEquals("netflow-v5", e.getParserName());
    }

    @Test
    void decodesV9TemplateAndData() {
        ByteBuffer b = buffer(20 + 40 + 29);
        b.putShort((short) 9).putShort((short) 1).putInt(1000).putInt(1_700_000_000)
                .putInt(1).putInt(7); // sourceId=7
        b.putShort((short) 0).putShort((short) 40);
        b.putShort((short) 256).putShort((short) 8);
        b.putShort((short) 8).putShort((short) 4);   // src ip
        b.putShort((short) 12).putShort((short) 4);  // dst ip
        b.putShort((short) 7).putShort((short) 2);   // src port
        b.putShort((short) 11).putShort((short) 2);  // dst port
        b.putShort((short) 4).putShort((short) 1);   // protocol
        b.putShort((short) 2).putShort((short) 4);   // packets
        b.putShort((short) 1).putShort((short) 4);   // bytes
        b.putShort((short) 22).putShort((short) 4);  // first switched
        b.putShort((short) 256).putShort((short) 29);
        ip(b, 203, 0, 113, 1);
        ip(b, 198, 51, 100, 2);
        b.putShort((short) 5555).putShort((short) 80).put((byte) 6)
                .putInt(3).putInt(300).putInt(800);

        NetflowTemplateRegistry registry = new NetflowTemplateRegistry();
        List<NormalizedLogEvent> rows = new NetflowDecoder(registry, null).decode(b.array(), "192.168.1.2");
        assertEquals(1, rows.size());
        assertEquals("203.0.113.1", rows.get(0).getSourceIp());
        assertEquals(5555, rows.get(0).getSourcePort());
        assertEquals(3L, rows.get(0).getAttributes().get("packets"));
        assertEquals("netflow-v9", rows.get(0).getParserName(), "模板 ID 256 仍是 NetFlow v9，不能误标为 IPFIX");
        assertEquals(1, registry.size(), "模板应被缓存供后续数据 FlowSet 使用");
    }

    @Test
    void decodesIpfixMinimalTemplate() {
        ByteBuffer b = buffer(16 + 28 + 24);
        b.putShort((short) 10).putShort((short) 68).putInt(1_700_000_000).putInt(1).putInt(9);
        b.putShort((short) 2).putShort((short) 28);
        b.putShort((short) 256).putShort((short) 5);
        b.putShort((short) 8).putShort((short) 4);
        b.putShort((short) 12).putShort((short) 4);
        b.putShort((short) 7).putShort((short) 2);
        b.putShort((short) 11).putShort((short) 2);
        b.putShort((short) 1).putShort((short) 8);
        b.putShort((short) 256).putShort((short) 24);
        ip(b, 172, 16, 0, 1);
        ip(b, 172, 16, 0, 2);
        b.putShort((short) 12345).putShort((short) 443).putLong(9999L);

        List<NormalizedLogEvent> rows = new NetflowDecoder(new NetflowTemplateRegistry(), null)
                .decode(b.array(), "172.16.0.9");
        assertEquals(1, rows.size());
        assertEquals("ipfix", rows.get(0).getParserName());
        assertEquals(9999L, rows.get(0).getAttributes().get("bytes"));
    }

    @Test
    void unknownTemplateAndMalformedPacketAreDroppedAndCounted() {
        MetricsCollector metrics = new MetricsCollector();
        NetflowDecoder decoder = new NetflowDecoder(new NetflowTemplateRegistry(), metrics);
        ByteBuffer unknown = buffer(20 + 8);
        unknown.putShort((short) 9).putShort((short) 1).putInt(1000).putInt(1).putInt(1).putInt(1);
        unknown.putShort((short) 999).putShort((short) 8).putInt(0);
        assertTrue(decoder.decode(unknown.array(), "1.2.3.4").isEmpty());
        assertEquals(1L, metrics.get("netflow.unknown_template"));

        assertTrue(decoder.decode(new byte[]{1, 2, 3}, "1.2.3.4").isEmpty());
        assertTrue(decoder.decode(new byte[0], "1.2.3.4").isEmpty());
        assertEquals(2L, metrics.get("netflow.dropped"));
    }

    @Test
    void concurrentV5V9IpfixDecodingDoesNotMixVersions() throws Exception {
        NetflowTemplateRegistry registry = new NetflowTemplateRegistry();
        NetflowDecoder decoder = new NetflowDecoder(registry, null);
        byte[] v5 = v5Packet();
        byte[] v9 = v9Packet();
        byte[] ipfix = ipfixPacket();

        int threads = 9;
        int iterations = 200;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CyclicBarrier barrier = new CyclicBarrier(threads);
        List<Future<?>> futures = new ArrayList<>();
        try {
            for (int t = 0; t < threads; t++) {
                final int kind = t % 3;
                futures.add(pool.submit(() -> {
                    barrier.await();
                    for (int i = 0; i < iterations; i++) {
                        switch (kind) {
                            case 0 -> {
                                List<NormalizedLogEvent> rows = decoder.decode(v5, "192.168.1.2");
                                assertEquals(1, rows.size());
                                assertEquals("netflow-v5", rows.get(0).getParserName());
                                assertEquals("192.168.1.1", rows.get(0).getSourceIp());
                            }
                            case 1 -> {
                                List<NormalizedLogEvent> rows = decoder.decode(v9, "192.168.1.2");
                                assertEquals(1, rows.size());
                                assertEquals("netflow-v9", rows.get(0).getParserName(),
                                        "并发解析时 v9 不能被误标为 IPFIX");
                                assertEquals("203.0.113.1", rows.get(0).getSourceIp());
                            }
                            default -> {
                                List<NormalizedLogEvent> rows = decoder.decode(ipfix, "192.168.1.2");
                                assertEquals(1, rows.size());
                                assertEquals("ipfix", rows.get(0).getParserName(),
                                        "并发解析时 IPFIX 不能被误标为 v9");
                                assertEquals("172.16.0.1", rows.get(0).getSourceIp());
                            }
                        }
                    }
                    return null;
                }));
            }
            pool.shutdown();
            for (Future<?> f : futures) {
                f.get(30, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
    }
}
