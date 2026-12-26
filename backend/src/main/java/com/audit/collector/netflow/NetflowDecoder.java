package com.audit.collector.netflow;

import com.audit.collector.model.NormalizedLogEvent;
import com.audit.concurrent.MetricsCollector;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * NetFlow v5 / v9 与最小 IPFIX(v10) 解码器：纯函数，不执行 I/O。
 *
 * <p>所有读取都做边界检查；单报文记录数、模板字段数、字段长度均有上限；
 * 异常报文返回已解析部分并计数，不影响采集主链路。</p>
 */
public final class NetflowDecoder {

    public static final int MAX_FIELDS_PER_TEMPLATE = 64;
    public static final int MAX_FIELD_BYTES = 64;
    public static final int MAX_RECORDS_PER_DATAGRAM = 1000;

    private final NetflowTemplateRegistry templates;
    private final MetricsCollector metrics;
    private final int maxRecords;

    public NetflowDecoder(NetflowTemplateRegistry templates, MetricsCollector metrics) {
        this(templates, metrics, MAX_RECORDS_PER_DATAGRAM);
    }

    public NetflowDecoder(NetflowTemplateRegistry templates, MetricsCollector metrics, int maxRecords) {
        this.templates = templates;
        this.metrics = metrics;
        this.maxRecords = maxRecords > 0 ? maxRecords : MAX_RECORDS_PER_DATAGRAM;
    }

    /**
     * 解码单个报文。版本等解析上下文全部为调用栈局部变量/参数传递，
     * 实例无可变状态，可被多线程并发安全复用（BUG-05）。
     */
    public List<NormalizedLogEvent> decode(byte[] packet, String exporterIp) {
        List<NormalizedLogEvent> out = new ArrayList<>();
        if (packet == null || packet.length < 4) {
            dropped();
            return out;
        }
        ByteBuffer buf = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN);
        int version = buf.getShort(0) & 0xFFFF;
        try {
            switch (version) {
                case 5 -> decodeV5(buf, exporterIp, out);
                case 9 -> decodeV9(buf, exporterIp, out);
                case 10 -> decodeIpfix(buf, exporterIp, out);
                default -> dropped();
            }
        } catch (RuntimeException e) {
            dropped();
        }
        return out;
    }

    private void decodeV5(ByteBuffer b, String exporterIp, List<NormalizedLogEvent> out) {
        if (b.limit() < 24) {
            dropped();
            return;
        }
        b.position(2);
        int count = u16(b);
        long uptime = u32(b);
        long unixSecs = u32(b);
        u32(b); // unix_nsecs
        u32(b); // sequence
        u8(b);  // engine type
        u8(b);  // engine id
        u16(b); // sampling interval
        if (count <= 0 || count > maxRecords) {
            dropped();
            return;
        }
        for (int i = 0; i < count && b.remaining() >= 48; i++) {
            String src = ipv4(b);
            String dst = ipv4(b);
            ipv4(b);            // next hop
            u16(b); u16(b);     // input / output ifIndex
            long packets = u32(b);
            long bytes = u32(b);
            long first = u32(b);
            long last = u32(b);
            int srcPort = u16(b);
            int dstPort = u16(b);
            u8(b);              // pad1
            u8(b);              // tcp flags
            int proto = u8(b);
            u8(b); u16(b); u16(b); u8(b); u8(b); u16(b); // tos/src_as/dst_as/src_mask/dst_mask/pad2
            LocalDateTime start = flowTime(unixSecs, uptime, first);
            LocalDateTime end = flowTime(unixSecs, uptime, last);
            out.add(event("netflow-v5", "NetFlow v5", exporterIp, src, dst, srcPort, dstPort,
                    proto, packets, bytes, start, end));
        }
        decoded(out.size());
    }

    private void decodeV9(ByteBuffer b, String exporterIp, List<NormalizedLogEvent> out) {
        if (b.limit() < 20) {
            dropped();
            return;
        }
        b.position(2);
        int count = u16(b);
        long uptime = u32(b);
        long unixSecs = u32(b);
        u32(b);                 // sequence
        int sourceId = (int) u32(b);
        if (count > maxRecords) {
            dropped();
            return;
        }
        int before = out.size();
        parseFlowSets(b, exporterIp, out, sourceId, unixSecs, uptime, 0, 1, 9);
        decoded(out.size() - before);
    }

    /** IPFIX：报文头 16 字节（length/exportTime/sequence/observationId），模板 FlowSet id=2 */
    private void decodeIpfix(ByteBuffer b, String exporterIp, List<NormalizedLogEvent> out) {
        if (b.limit() < 16) {
            dropped();
            return;
        }
        b.position(2);
        int length = u16(b);
        long exportTime = u32(b);
        u32(b);                 // sequence
        int sourceId = (int) u32(b);
        if (length > 0) {
            b.limit(Math.min(length, b.limit()));
        }
        int before = out.size();
        parseFlowSets(b, exporterIp, out, sourceId, exportTime, 0, 2, 3, 10);
        decoded(out.size() - before);
    }

    /**
     * @param templateSetId 模板 FlowSet ID（v9=0 / IPFIX=2）
     * @param optionSetId   选项模板 FlowSet ID（v9=1 / IPFIX=3），跳过
     */
    private void parseFlowSets(ByteBuffer b, String exporterIp, List<NormalizedLogEvent> out,
                               int sourceId, long unixSecs, long uptime, int templateSetId, int optionSetId,
                               int version) {
        while (b.remaining() >= 4) {
            int setId = u16(b);
            int setLength = u16(b);
            // 此时已读完 4 字节 FlowSet 头，剩余内容长度应为 setLength-4
            if (setLength < 4 || setLength > b.remaining() + 4) {
                dropped();
                return;
            }
            int end = Math.min(b.limit(), b.position() + setLength - 4);
            if (setId == templateSetId) {
                parseTemplate(b, end, sourceId);
            } else if (setId == optionSetId) {
                // 选项模板不携带流记录，最小实现跳过
            } else {
                NetflowTemplateRegistry.Template t = templates.get(sourceId, setId);
                if (t == null || t.fields().isEmpty() || t.recordLength() <= 0
                        || t.recordLength() > MAX_FIELDS_PER_TEMPLATE * MAX_FIELD_BYTES) {
                    unknownTemplate();
                } else {
                    parseData(b, end, t, exporterIp, out, unixSecs, uptime, version);
                }
            }
            b.position(end);
        }
    }

    private void parseTemplate(ByteBuffer b, int end, int sourceId) {
        while (b.position() + 4 <= end) {
            int templateId = u16(b);
            int fieldCount = u16(b);
            if (fieldCount <= 0 || fieldCount > MAX_FIELDS_PER_TEMPLATE) {
                dropped();
                return;
            }
            Map<Integer, Integer> fields = new LinkedHashMap<>();
            for (int i = 0; i < fieldCount && b.position() + 4 <= end; i++) {
                int id = u16(b);
                int len = u16(b);
                if (id > 0 && len > 0 && len <= MAX_FIELD_BYTES) {
                    fields.put(id, len);
                }
            }
            if (!fields.isEmpty()) templates.put(sourceId, templateId, fields);
        }
    }

    private void parseData(ByteBuffer b, int end, NetflowTemplateRegistry.Template t, String exporterIp,
                           List<NormalizedLogEvent> out, long unixSecs, long uptime, int version) {
        int recordLen = t.recordLength();
        boolean v9 = version == 9;
        while (b.position() + recordLen <= end && out.size() < maxRecords) {
            String src = null, dst = null;
            int srcPort = 0, dstPort = 0, proto = 0;
            long packets = 0, bytes = 0;
            LocalDateTime start = null, end2 = null;
            for (Map.Entry<Integer, Integer> field : t.fields().entrySet()) {
                int id = field.getKey();
                int len = field.getValue();
                switch (id) {
                    case 1 -> bytes = number(b, len);   // IN_BYTES
                    case 2 -> packets = number(b, len); // IN_PKTS
                    case 4 -> proto = (int) number(b, len);
                    case 7 -> srcPort = (int) number(b, len);
                    case 8 -> src = ipv4OrSkip(b, len);
                    case 11 -> dstPort = (int) number(b, len);
                    case 12 -> dst = ipv4OrSkip(b, len);
                    case 21 -> end2 = flowTime(unixSecs, uptime, number(b, len));
                    case 22 -> start = flowTime(unixSecs, uptime, number(b, len));
                    case 152 -> start = epochMillis(number(b, len));      // IPFIX flowStartMilliseconds
                    case 153 -> end2 = epochMillis(number(b, len));       // IPFIX flowEndMilliseconds
                    default -> skip(b, len);
                }
            }
            if (src != null && dst != null) {
                out.add(event(v9 ? "netflow-v9" : "ipfix",
                        v9 ? "NetFlow v9" : "IPFIX", exporterIp, src, dst,
                        srcPort, dstPort, proto, packets, bytes,
                        start == null ? LocalDateTime.now() : start,
                        end2 == null ? LocalDateTime.now() : end2));
            }
        }
    }

    private NormalizedLogEvent event(String parser, String product, String exporterIp, String src,
                                     String dst, int srcPort, int dstPort, int proto,
                                     long packets, long bytes, LocalDateTime start, LocalDateTime end) {
        Map<String, Object> attrs = new LinkedHashMap<>();
        attrs.put("packets", packets);
        attrs.put("bytes", bytes);
        attrs.put("flowStart", start.toString());
        attrs.put("flowEnd", end.toString());
        attrs.put("exporter", exporterIp);
        String message = String.format("%s:%d -> %s:%d proto=%d packets=%d bytes=%d",
                src, srcPort, dst, dstPort, proto, packets, bytes);
        return NormalizedLogEvent.builder()
                .logType("netflow")
                .vendor("NetFlow")
                .product(product)
                .eventName("flow")
                .eventCategory("网络流量")
                .sourceIp(src)
                .destIp(dst)
                .sourcePort(srcPort == 0 ? null : srcPort)
                .destPort(dstPort == 0 ? null : dstPort)
                .protocol(protocolName(proto))
                .logTime(start)
                .lastTime(end)
                .message(message)
                .rawMessage(message)
                .attributes(attrs)
                .parserName(parser)
                .parseStatus("PARSED")
                .datasource(exporterIp)
                .build();
    }

    private static String protocolName(int p) {
        return switch (p) {
            case 1 -> "ICMP";
            case 6 -> "TCP";
            case 17 -> "UDP";
            case 47 -> "GRE";
            case 58 -> "ICMPv6";
            default -> p == 0 ? "UNKNOWN" : String.valueOf(p);
        };
    }

    /** NetFlow v9 时间戳为设备启动后的毫秒数，换算到 unix 秒基准 */
    private static LocalDateTime flowTime(long unixSecs, long uptime, long tick) {
        long delta = Math.max(0, uptime - tick) / 1000L;
        return LocalDateTime.ofInstant(Instant.ofEpochMilli(Math.max(0, unixSecs - delta) * 1000L),
                ZoneId.systemDefault());
    }

    private static LocalDateTime epochMillis(long millis) {
        return LocalDateTime.ofInstant(Instant.ofEpochMilli(millis), ZoneId.systemDefault());
    }

    private static String ipv4OrSkip(ByteBuffer b, int len) {
        return len == 4 ? ipv4(b) : skipString(b, len);
    }

    private static String skipString(ByteBuffer b, int len) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < len; i++) sb.append(String.format("%02x", u8(b)));
        return sb.toString();
    }

    private static long number(ByteBuffer b, int len) {
        return switch (len) {
            case 1 -> u8(b);
            case 2 -> u16(b);
            case 4 -> u32(b);
            case 8 -> b.getLong() & 0x7FFFFFFFFFFFFFFFL; // 高位保留符号位，避免负数
            default -> {
                skip(b, len);
                yield 0;
            }
        };
    }

    private static void skip(ByteBuffer b, int len) {
        b.position(Math.min(b.limit(), b.position() + Math.max(0, len)));
    }

    private static String ipv4(ByteBuffer b) {
        int a = u8(b), c = u8(b), d = u8(b), e = u8(b);
        return a + "." + c + "." + d + "." + e;
    }

    private static int u8(ByteBuffer b) {
        return b.position() < b.limit() ? b.get() & 0xFF : 0;
    }

    private static int u16(ByteBuffer b) {
        return b.position() + 2 <= b.limit() ? b.getShort() & 0xFFFF : 0;
    }

    private static long u32(ByteBuffer b) {
        return b.position() + 4 <= b.limit() ? b.getInt() & 0xFFFFFFFFL : 0;
    }

    private void dropped() {
        if (metrics != null) metrics.increment("netflow.dropped");
    }

    private void unknownTemplate() {
        if (metrics != null) metrics.increment("netflow.unknown_template");
    }

    private void decoded(int n) {
        if (metrics != null && n > 0) metrics.increment("netflow.decoded");
    }
}
