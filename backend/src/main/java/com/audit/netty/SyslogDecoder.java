package com.audit.netty;

import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.socket.DatagramPacket;
import io.netty.handler.codec.MessageToMessageDecoder;
import io.netty.util.CharsetUtil;
import lombok.extern.slf4j.Slf4j;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Syslog 解码器：兼容 RFC3164 / RFC5424，以及主流厂商（华为/华三/思科/深信服等）私有格式
 */
@Slf4j
public class SyslogDecoder extends MessageToMessageDecoder<DatagramPacket> {

    // RFC5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
    private static final Pattern RFC5424 = Pattern.compile(
            "^<(\\d{1,3})>(\\d+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(.*)$");
    // 厂商变体（华为 VRP/H3C）：<PRI>MMM d yyyy HH:mm:ss HOST SLOT %MODULE-LEVEL: MSG
    // 年份居中且 tag 后可带槽位（如 MPU0）；必须在 RFC3164 之前匹配，否则整行被当正文
    private static final Pattern VENDOR_YEAR = Pattern.compile(
            "^<(\\d{1,3})>([A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{4}\\s+\\d{2}:\\d{2}:\\d{2})\\s+(\\S+)\\s+(?:\\S{1,16}\\s+)?([^\\[\\s:]+)(?:\\[(\\d+)\\])?:\\s*(.*)$");
    // RFC3164: <PRI>TIMESTAMP HOSTNAME TAG[PID]: MSG
    private static final Pattern RFC3164 = Pattern.compile(
            "^<(\\d{1,3})>([A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})\\s+(\\S+)\\s+([^\\[\\s:]+)(?:\\[(\\d+)\\])?:\\s*(.*)$");
    // ISO 时间戳前缀（多数厂商）
    private static final Pattern ISO_PREFIX = Pattern.compile(
            "^<(\\d{1,3})>(\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?)\\s+(\\S+)\\s+([^\\[\\s:]+)(?:\\[(\\d+)\\])?:\\s*(.*)$");

    private static final DateTimeFormatter ISO_FMT = DateTimeFormatter.ISO_OFFSET_DATE_TIME;

    // 预编译：原实现为每条报文重复 compile 4 个正则，是高频采集下的主要 CPU 热点
    private static final Pattern SRC_IP = Pattern.compile(
            "(?:src[_-]?ip|source[_-]?ip|sourceAddress|cip)\\s*[=:]\\s*(\\d{1,3}(?:\\.\\d{1,3}){3})",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern DST_IP = Pattern.compile(
            "(?:dst[_-]?ip|dest[_-]?ip|destinationAddress)\\s*[=:]\\s*(\\d{1,3}(?:\\.\\d{1,3}){3})",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern USER = Pattern.compile(
            "(?:user(?:name)?|account|suser)\\s*[=:]\\s*([\\w.-]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern FAIL_HINT = Pattern.compile(
            "fail|failed|invalid|failure|拒绝|失败", Pattern.CASE_INSENSITIVE);
    private static final Pattern LOGIN_HINT = Pattern.compile(
            "login|logon|登录", Pattern.CASE_INSENSITIVE);

    /** 安全修复：单条 syslog 报文最大字节数，超出直接丢弃，防止超大报文导致内存耗尽 */
    private static final int MAX_FRAME_BYTES = 65535;
    /** 字段抽取只处理前 N 个字符，避免 64KB 报文上的正则回溯开销 */
    private static final int ENRICH_MAX_CHARS = 4096;

    @Override
    protected void decode(ChannelHandlerContext ctx, DatagramPacket packet, List<Object> out) {
        try {
            ByteBuf buf = packet.content();
            // 安全修复：解码前强制长度校验，避免大报文 toString 分配大对象
            int readable = buf.readableBytes();
            if (readable <= 0 || readable > MAX_FRAME_BYTES) {
                log.warn("丢弃异常 syslog 报文，长度={} bytes", readable);
                return;
            }
            String raw = buf.toString(StandardCharsets.UTF_8);
            String clientIp = "";
            if (packet.sender() instanceof InetSocketAddress addr) {
                clientIp = addr.getAddress().getHostAddress();
            }
            SyslogMessage msg = parse(raw, clientIp);
            if (msg != null) {
                out.add(msg);
            }
        } catch (Exception e) {
            log.warn("Syslog 解码失败: {}", e.getMessage());
        }
    }

    /** 解析 syslog 原始报文 */
    public static SyslogMessage parse(String raw, String clientIp) {
        if (raw == null || raw.isBlank()) return null;
        SyslogMessage m = new SyslogMessage();
        m.setRawMessage(raw);
        m.setClientIp(clientIp);
        m.setTransport("UDP");
        m.setLogTime(LocalDateTime.now());

        Matcher iso = ISO_PREFIX.matcher(raw);
        Matcher rfc5424 = RFC5424.matcher(raw);
        Matcher vendorYear = VENDOR_YEAR.matcher(raw);
        Matcher rfc3164 = RFC3164.matcher(raw);

        try {
            if (iso.matches()) {
                int pri = Integer.parseInt(iso.group(1));
                setPriority(m, pri);
                parseTime(m, iso.group(2));
                m.setHostName(iso.group(3));
                m.setProgram(iso.group(4));
                m.setProcessId(iso.group(5));
                m.setMessage(iso.group(6));
            } else if (vendorYear.matches()) {
                int pri = Integer.parseInt(vendorYear.group(1));
                setPriority(m, pri);
                parseTime(m, vendorYear.group(2));
                m.setHostName(vendorYear.group(3));
                m.setProgram(vendorYear.group(4));
                m.setProcessId(vendorYear.group(5));
                // 正文只包含 msg 部分，PRI/时间戳/tag 不再参与规则正则匹配
                m.setMessage(vendorYear.group(6));
                m.setVendor("华为");
            } else if (rfc5424.matches()) {
                int pri = Integer.parseInt(rfc5424.group(1));
                setPriority(m, pri);
                parseTime(m, rfc5424.group(3));
                m.setHostName(rfc5424.group(4));
                m.setProgram(rfc5424.group(5));
                m.setProcessId(rfc5424.group(6));
                m.setMessage(rfc5424.group(8));
            } else if (rfc3164.matches()) {
                int pri = Integer.parseInt(rfc3164.group(1));
                setPriority(m, pri);
                parseTime(m, rfc3164.group(2));
                m.setHostName(rfc3164.group(3));
                m.setProgram(rfc3164.group(4));
                m.setProcessId(rfc3164.group(5));
                m.setMessage(rfc3164.group(6));
            } else {
                // 非标准格式：整行作为消息正文，尽力提取 IP 和用户名
                m.setMessage(raw);
                m.setHostName(clientIp);
            }
        } catch (Exception e) {
            m.setMessage(raw);
        }

        // 尽力提取源/目的 IP 与用户名（覆盖常见厂商字段命名）
        enrichFields(m);
        // 缺少显式源 IP 时，以报文发送方地址作为日志来源，避免审计记录出现空来源
        if (m.getSourceIp() == null || m.getSourceIp().isBlank()) {
            m.setSourceIp(clientIp);
        }
        m.setThreatLevel(mapThreatLevel(m.getSeverity()));
        m.setVendor(guessVendor(m.getRawMessage()));
        return m;
    }

    private static void setPriority(SyslogMessage m, int pri) {
        m.setFacility(pri / 8);
        m.setSeverity(pri % 8);
    }

    private static void parseTime(SyslogMessage m, String ts) {
        try {
            String s = ts.trim();
            boolean hasOffset = s.endsWith("Z") || s.matches(".*[+-]\\d{2}:?\\d{2}$");
            if (hasOffset) {
                m.setLogTime(LocalDateTime.ofInstant(Instant.from(ISO_FMT.parse(s)), ZoneId.systemDefault()));
            } else if (s.matches("\\d{4}-\\d{2}-\\d{2}T.*")) {
                // RFC5424 允许省略时区（NILVALUE），按本地时间解析（原实现会回退到当前时间）
                m.setLogTime(LocalDateTime.parse(s));
            } else if (s.matches("[A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{4}\\s+\\d{2}:\\d{2}:\\d{2}")) {
                // 厂商变体：MMM d yyyy HH:mm:ss（年份居中，华为 VRP/H3C 常见）
                m.setLogTime(LocalDateTime.parse(s.replaceAll("\\s+", " "),
                        DateTimeFormatter.ofPattern("MMM d yyyy HH:mm:ss", java.util.Locale.ENGLISH)));
            } else if (s.matches("\\d{4}-\\d{2}-\\d{2}\\s+.*")) {
                m.setLogTime(LocalDateTime.parse(s.replace(' ', 'T')));
            } else {
                // RFC3164: MMM dd HH:mm:ss (无年份)，补当前年
                String withYear = LocalDateTime.now().getYear() + " " + s;
                m.setLogTime(LocalDateTime.parse(withYear,
                        DateTimeFormatter.ofPattern("yyyy MMM d HH:mm:ss", java.util.Locale.ENGLISH)));
            }
        } catch (Exception e) {
            m.setLogTime(LocalDateTime.now());
        }
    }

    /** 从正文中尽力提取 IP/用户名（兼容多厂商字段） */
    private static void enrichFields(SyslogMessage m) {
        String text = m.getMessage() == null ? "" : m.getMessage();
        if (text.length() > ENRICH_MAX_CHARS) {
            text = text.substring(0, ENRICH_MAX_CHARS);
        }
        Matcher ipm = SRC_IP.matcher(text);
        if (ipm.find()) m.setSourceIp(ipm.group(1));
        Matcher dipm = DST_IP.matcher(text);
        if (dipm.find()) m.setDestIp(dipm.group(1));
        Matcher um = USER.matcher(text);
        if (um.find()) m.setUserName(um.group(1));

        // 登录失败 -> 暴力破解候选（使用预编译正则 + find，避免每条报文重复编译）
        if (FAIL_HINT.matcher(text).find()) {
            m.setEventCategory("认证失败");
        } else if (LOGIN_HINT.matcher(text).find()) {
            m.setEventCategory("登录事件");
        }
    }

    /** severity(0=emerg 最严重) 映射到威胁等级 1-5 */
    private static int mapThreatLevel(Integer severity) {
        if (severity == null) return 2;
        return switch (severity) {
            case 0, 1, 2 -> 5;
            case 3 -> 4;
            case 4 -> 3;
            case 5 -> 2;
            default -> 1;
        };
    }

    /** 根据报文特征猜测厂商 */
    private static String guessVendor(String raw) {
        if (raw == null) return "通用";
        String r = raw.toLowerCase();
        if (r.contains("huawei") || r.contains("%%01") || r.contains("huawei-")) return "华为";
        if (r.contains("h3c") || r.contains("h3c-")) return "华三";
        if (r.contains("cisco") || r.contains("%lineproto") || r.contains("%auth")) return "思科";
        if (r.contains("sangfor") || r.contains("深信服")) return "深信服";
        if (r.contains("fortinet") || r.contains("fortigate")) return "飞塔";
        if (r.contains("palo alto") || r.contains("panos")) return "Palo Alto";
        if (r.contains("openssh") || r.contains("sshd")) return "OpenSSH";
        if (r.contains("nginx")) return "Nginx";
        if (r.contains("mysql")) return "MySQL";
        return "通用";
    }
}
