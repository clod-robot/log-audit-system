package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 【策略】Windows 事件日志（EVTX 经 Winlogbeat/Agent 转出的 XML 形态）
 *
 * <p>覆盖 Security / System / Application / Sysmon 等通道，解析 System 头 + EventData 键值。
 * XML 解析强制关闭 DOCTYPE 与外部实体，杜绝 XXE。</p>
 */
public final class WindowsEventLogParser implements LogParser {

    private static final DateTimeFormatter ISO = DateTimeFormatter.ISO_OFFSET_DATE_TIME;
    /** 单条 XML 解析上限：防止超大报文触发 DOM 内存放大（DoS） */
    private static final int MAX_XML_CHARS = 512 * 1024;

    /**
     * 线程级安全解析器工厂：DocumentBuilderFactory 非线程安全且创建开销较大，
     * 高吞吐下按线程复用；XXE/外部实体在创建时一次性关闭。
     */
    private static final ThreadLocal<DocumentBuilderFactory> SECURE_FACTORY = ThreadLocal.withInitial(() -> {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        setFeature(factory, "http://apache.org/xml/features/disallow-doctype-decl", true);
        setFeature(factory, "http://xml.org/sax/features/external-general-entities", false);
        setFeature(factory, "http://xml.org/sax/features/external-parameter-entities", false);
        setFeature(factory, "http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        try {
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        } catch (Exception ignore) {
            // 个别 XML 实现不支持该属性，特征开关已足以阻断 XXE
        }
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        return factory;
    });

    private static void setFeature(DocumentBuilderFactory factory, String name, boolean value) {
        try {
            factory.setFeature(name, value);
        } catch (Exception ignore) {
            // 部分实现不支持个别特征，保持默认并继续
        }
    }

    @Override
    public String name() {
        return "windows-event";
    }

    @Override
    public int order() {
        return 16;
    }

    @Override
    public double score(ParseContext context) {
        String text = context.getTrimmed();
        if (text.length() < 40 || text.length() > MAX_XML_CHARS) {
            return 0;
        }
        if (text.startsWith("<Event") || text.startsWith("<?xml")) {
            return text.contains("<System>") || text.contains("<EventData") ? 0.94 : 0.6;
        }
        return 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String raw = context.getTrimmed();
        if (raw.length() > MAX_XML_CHARS) {
            return null;
        }
        try {
            DocumentBuilder builder = SECURE_FACTORY.get().newDocumentBuilder();
            Document doc = builder.parse(new ByteArrayInputStream(raw.getBytes(StandardCharsets.UTF_8)));
            Element root = doc.getDocumentElement();
            if (root == null || !"Event".equalsIgnoreCase(root.getNodeName())) {
                return null;
            }

            Map<String, Object> fields = new LinkedHashMap<>();
            Element system = firstChild(root, "System");
            String provider = null;
            String eventId = null;
            String level = null;
            String channel = null;
            String computer = null;
            String timeCreated = null;
            String recordId = null;

            if (system != null) {
                Element providerEl = firstChild(system, "Provider");
                provider = providerEl == null ? null : attr(providerEl, "Name");
                eventId = textOf(firstChild(system, "EventID"));
                level = textOf(firstChild(system, "Level"));
                channel = textOf(firstChild(system, "Channel"));
                computer = textOf(firstChild(system, "Computer"));
                recordId = textOf(firstChild(system, "EventRecordID"));
                Element timeEl = firstChild(system, "TimeCreated");
                timeCreated = timeEl == null ? null : attr(timeEl, "SystemTime");
            }

            // 注意：不能使用规范字段名 event_id —— normalize 层会把它当作「上游事件 ID」
            // 写入 audit_log.event_id，导致同编号事件（如每次登录失败的 4625）被唯一键并成一条。
            putIfNotNull(fields, "windows_event_id", eventId);
            putIfNotNull(fields, "event_name", join(provider, eventId));
            putIfNotNull(fields, "event_category", channel == null ? "windows" : channel);
            putIfNotNull(fields, "host_name", computer);
            fields.put("vendor", "Microsoft");
            putIfNotNull(fields, "product", provider);
            putIfNotNull(fields, "record_id", recordId);
            putIfNotNull(fields, "windows_level", level);
            putIfNotNull(fields, "threat_level", levelToThreat(level));
            if (timeCreated != null) {
                putIfNotNull(fields, "log_time", parseTime(timeCreated));
            }

            // EventData：<Data Name="TargetUserName">administrator</Data>
            Element eventData = firstChild(root, "EventData");
            if (eventData != null) {
                for (Element data : children(eventData, "Data")) {
                    String name = attr(data, "Name");
                    if (name == null || name.isBlank()) {
                        continue;
                    }
                    putIfNotNull(fields, name, textOf(data));
                }
            }
            // UserData：子元素名即字段名
            Element userData = firstChild(root, "UserData");
            if (userData != null) {
                for (Element child : children(userData, null)) {
                    collectLeaf(fields, child, child.getNodeName(), 0);
                }
            }
            // 渲染后的 Message（若有）
            String rendered = null;
            Element rendering = firstChild(root, "RenderingInfo");
            if (rendering != null) {
                rendered = textOf(firstChild(rendering, "Message"));
            }

            // 常用字段别名收敛
            alias(fields, "source_ip", "IpAddress", "SourceIp", "RemoteIP", "ClientAddress");
            alias(fields, "dest_ip", "DestAddress", "DestinationIp", "ServerAddress");
            alias(fields, "user_name", "TargetUserName", "SubjectUserName", "AccountName", "User");
            alias(fields, "source_port", "SourcePort", "IpPort");
            alias(fields, "dest_port", "DestPort");

            String message = rendered != null && !rendered.isBlank() ? rendered : context.getTrimmed();
            fields.put("message", message);
            fields.put("raw_message", context.getTrimmed());
            ParseResult result = ParseResult.of(name(), 0.93, fields);
            result.setLogType("windows");
            return result;
        } catch (Exception e) {
            return null;
        }
    }

    private static void putIfNotNull(Map<String, Object> fields, String key, Object value) {
        if (value != null && !(value instanceof String s && s.isBlank())) {
            fields.put(key, value);
        }
    }

    private static void collectLeaf(Map<String, Object> fields, Element element, String key, int depth) {
        if (depth > 3) {
            return;
        }
        NodeList children = element.getChildNodes();
        boolean hasElement = false;
        for (int i = 0; i < children.getLength(); i++) {
            if (children.item(i).getNodeType() == Node.ELEMENT_NODE) {
                hasElement = true;
                Element child = (Element) children.item(i);
                collectLeaf(fields, child, child.getNodeName(), depth + 1);
            }
        }
        if (!hasElement) {
            String text = element.getTextContent();
            if (text != null && !text.isBlank()) {
                fields.putIfAbsent(key, text.trim());
            }
        }
    }

    private static void alias(Map<String, Object> fields, String target, String... names) {
        if (fields.containsKey(target)) {
            return;
        }
        for (String name : names) {
            Object value = fields.get(name);
            if (value != null && !String.valueOf(value).isBlank()) {
                fields.put(target, value);
                return;
            }
        }
    }

    private static Integer levelToThreat(String level) {
        // Windows Level: 1 Critical, 2 Error, 3 Warning, 4 Information, 5 Verbose
        if (level == null) {
            return null;
        }
        try {
            return switch (Integer.parseInt(level.trim())) {
                case 1 -> 5;
                case 2 -> 4;
                case 3 -> 3;
                case 4 -> 2;
                default -> 1;
            };
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static LocalDateTime parseTime(String value) {
        try {
            return OffsetDateTime.parse(value, ISO).atZoneSameInstant(ZoneId.systemDefault()).toLocalDateTime();
        } catch (Exception e) {
            try {
                return LocalDateTime.parse(value.replace('Z', ' ').trim());
            } catch (Exception ignore) {
                return null;
            }
        }
    }

    private static Element firstChild(Element parent, String name) {
        if (parent == null) {
            return null;
        }
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node node = children.item(i);
            if (node.getNodeType() == Node.ELEMENT_NODE) {
                if (name == null) {
                    return (Element) node;
                }
                String nodeName = node.getNodeName();
                if (name.equalsIgnoreCase(nodeName) || nodeName.endsWith(":" + name)) {
                    return (Element) node;
                }
            }
        }
        return null;
    }

    private static Iterable<Element> children(Element parent, String name) {
        java.util.List<Element> list = new java.util.ArrayList<>();
        if (parent == null) {
            return list;
        }
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node node = children.item(i);
            if (node.getNodeType() != Node.ELEMENT_NODE) {
                continue;
            }
            String nodeName = node.getNodeName();
            if (name == null || name.equalsIgnoreCase(nodeName) || nodeName.endsWith(":" + name)) {
                list.add((Element) node);
            }
        }
        return list;
    }

    private static String attr(Element element, String name) {
        String value = element.getAttribute(name);
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static String textOf(Element element) {
        if (element == null) {
            return null;
        }
        String text = element.getTextContent();
        return text == null || text.isBlank() ? null : text.trim();
    }

    private static String join(String a, String b) {
        if (a == null) {
            return b;
        }
        return b == null ? a : a + "/" + b;
    }
}
