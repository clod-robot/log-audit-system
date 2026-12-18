package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 【策略】SNMP Trap 解析（net-snmp / 厂商私有 MIB 的文本化 Trap）
 *
 * <p>典型形态：</p>
 * <pre>
 *   SNMPv2-MIB::snmpTrapOID.0 = 1.3.6.1.6.3.1.1.5.3
 *   agentAddress = 10.0.0.8
 *   sysName = core-sw-01
 * </pre>
 */
public final class SnmpTrapLogParser implements LogParser {

    private static final Pattern TRAP_HINT = Pattern.compile(
            "snmpTrapOID|SNMPv2-MIB|SNMPv2-SMI|1\\.3\\.6\\.1\\.6\\.3\\.1\\.1\\.4\\.1\\.0|AgentAddress",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern KV = Pattern.compile(
            "([A-Za-z_][A-Za-z0-9_.\\-]*?)(?:\\.\\d+)?\\s*(?:=|:(?!:))\\s*(\"[^\"]{0,256}\"|'[^']{0,256}'|[^\\s,;&|]{1,256})");
    private static final Pattern OID = Pattern.compile("^(\\d+\\.){6,}\\d+$");
    private static final Pattern IPV4 = Pattern.compile("\\d{1,3}(?:\\.\\d{1,3}){3}");

    @Override
    public String name() {
        return "snmp-trap";
    }

    @Override
    public int order() {
        return 14;
    }

    @Override
    public double score(ParseContext context) {
        String text = context.getTrimmed();
        if (text.length() < 8 || text.length() > 65536) {
            return 0;
        }
        String protocol = context.protocol();
        if ("SNMP_TRAP".equalsIgnoreCase(protocol)) {
            return text.length() > 20 ? 0.95 : 0.5;
        }
        // 廉价前置判定：Trap 文本必含 key=value 或 OID 标记
        if (text.indexOf('=') < 0 && text.indexOf("1.3.6.1") < 0) {
            return 0;
        }
        return TRAP_HINT.matcher(text).find() ? 0.88 : 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String text = context.getTrimmed();
        Map<String, Object> fields = new LinkedHashMap<>();
        String trapOid = null;
        Matcher matcher = KV.matcher(text);
        int count = 0;
        while (matcher.find() && count < 64) {
            String key = matcher.group(1);
            String value = ParserSupport.stripQuotes(matcher.group(2).trim());
            String lower = key.toLowerCase();
            if (lower.startsWith("snmptrapoid") || "trapoid".equals(lower)) {
                trapOid = value;
                fields.put("event_name", "snmp_trap " + value);
            } else if (lower.contains("agentaddress") || lower.contains("agentip")) {
                fields.put("source_ip", value);
            } else if (lower.contains("sysname") || lower.contains("hostname")) {
                fields.put("host_name", value);
            } else if (lower.contains("severity") || lower.contains("level")) {
                Integer threat = ParserSupport.severityToThreat(value);
                if (threat != null) {
                    fields.put("threat_level", threat);
                }
            } else if (lower.contains("enterprise") || lower.contains("vendor")) {
                fields.put("vendor", value);
            } else if (lower.contains("trapname") || lower.contains("eventname")) {
                fields.put("event_name", value);
            } else if (!fields.containsKey(key)) {
                fields.put(key, value);
            }
            count++;
        }
        if (fields.isEmpty()) {
            return null;
        }
        fields.putIfAbsent("message", text);
        fields.put("raw_message", text);
        fields.putIfAbsent("event_category", "网络监控");
        fields.putIfAbsent("source_ip", context.getSourceIp());
        if (trapOid != null && OID.matcher(trapOid).matches()) {
            fields.put("trap_oid", trapOid);
        } else {
            Matcher ip = IPV4.matcher(text);
            if (ip.find()) {
                fields.putIfAbsent("source_ip", ip.group());
            }
        }
        ParseResult result = ParseResult.of(name(), 0.9, fields);
        result.setLogType("snmp_trap");
        return result;
    }
}
