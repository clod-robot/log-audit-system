package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 【策略】MySQL 慢查询日志
 *
 * <pre>
 *   # Time: 2026-11-21T10:00:00.123456+08:00
 *   # User@Host: app[app] @ 10.0.0.8 [10.0.0.8]  Id: 1234
 *   # Query_time: 12.345  Lock_time: 0.001 Rows_sent: 10  Rows_examined: 100000
 *   SELECT * FROM orders WHERE ...
 * </pre>
 */
public final class MysqlSlowQueryParser implements LogParser {

    private static final Pattern HEAD = Pattern.compile("(?m)^#\\s*(Time|User@Host|Query_time)\\s*:");
    private static final Pattern TIME = Pattern.compile("(?m)^#\\s*Time:\\s*(\\S+)");
    private static final Pattern USER_HOST = Pattern.compile(
            "(?m)^#\\s*User@Host:\\s*([^\\s\\[]+)(?:\\[[^\\]]*])?\\s*@\\s*([^\\s\\[]+)(?:\\[([^\\]]*)])?");
    private static final Pattern QUERY = Pattern.compile(
            "(?m)^#\\s*Query_time:\\s*([0-9.]+)\\s+Lock_time:\\s*([0-9.]+)\\s+Rows_sent:\\s*(\\d+)\\s+Rows_examined:\\s*(\\d+)");
    private static final Pattern SQL = Pattern.compile(
            "(?ms)(?:^|\\n)(?:use\\s+\\S+;\\s*)?(SELECT|UPDATE|DELETE|INSERT|REPLACE|ALTER|CREATE|DROP)\\s");

    @Override
    public String name() {
        return "mysql-slow";
    }

    @Override
    public int order() {
        return 36;
    }

    @Override
    public double score(ParseContext context) {
        String text = context.getTrimmed();
        if (text.length() < 20 || text.length() > 65536) {
            return 0;
        }
        // 廉价前置判定：慢查询日志必有 # 注释头
        if (text.indexOf("# Time") < 0 && text.indexOf("# Query_time") < 0
                && text.indexOf("# User@Host") < 0) {
            return 0;
        }
        return HEAD.matcher(text).find() ? 0.94 : 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String text = context.getTrimmed();
        Map<String, Object> fields = new LinkedHashMap<>();
        Matcher time = TIME.matcher(text);
        if (time.find()) {
            Object parsed = NormalizationTime.tryParse(time.group(1));
            if (parsed != null) {
                fields.put("log_time", parsed);
            }
        }
        Matcher user = USER_HOST.matcher(text);
        if (user.find()) {
            fields.put("user_name", user.group(1));
            fields.put("host_name", user.group(2));
            fields.put("source_ip", user.group(3) == null ? user.group(2) : user.group(3));
        }
        double queryTime = 0;
        Matcher query = QUERY.matcher(text);
        if (query.find()) {
            queryTime = parseDouble(query.group(1));
            fields.put("query_time", query.group(1));
            fields.put("lock_time", query.group(2));
            fields.put("rows_sent", ParserSupport.intOrNull(query.group(3)));
            fields.put("rows_examined", ParserSupport.intOrNull(query.group(4)));
            fields.put("threat_level", queryTime >= 60 ? 4 : queryTime >= 10 ? 3 : 2);
        }
        Matcher sql = SQL.matcher(text);
        String statement = null;
        if (sql.find()) {
            statement = text.substring(sql.start(1)).trim();
            fields.put("event_name", "slow_query_" + sql.group(1).toLowerCase());
            // SQL 语句截断，避免超长语句占满属性空间
            fields.put("sql_statement", statement.length() > 2048 ? statement.substring(0, 2048) : statement);
        }
        fields.putIfAbsent("event_name", "slow_query");
        fields.put("event_category", "数据库");
        fields.put("protocol", "MySQL");
        fields.put("message", text);
        fields.put("raw_message", text);
        ParseResult result = ParseResult.of(name(), 0.9, fields);
        result.setLogType("database");
        return result;
    }

    private static double parseDouble(String value) {
        try {
            return Double.parseDouble(value);
        } catch (Exception e) {
            return 0;
        }
    }
}
