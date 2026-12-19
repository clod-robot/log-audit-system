package com.audit.collector.core;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * JDBC 采集配置安全校验。
 *
 * <p>数据源的 JDBC URL、驱动类由配置（configJson）提供，如果不加约束，攻击者可借助：</p>
 * <ul>
 *   <li>MySQL Connector/J 的 {@code autoDeserialize=true} + 恶意 MySQL 服务端返回序列化对象，
 *       触发服务端 Java 反序列化（JDBC attack → gadget chain RCE）；</li>
 *   <li>{@code statementInterceptors/queryInterceptors/socketFactory/propertiesTransform} 等参数
 *       指定任意类并触发类加载/反射调用；</li>
 *   <li>{@code allowLoadLocalInfile=true} 读取服务器本地文件外带；</li>
 *   <li>任意 {@code Class.forName(driver)} 初始化非 JDBC 驱动类。</li>
 * </ul>
 *
 * <p>因此仅允许明确的数据库协议前缀与驱动类白名单，并拒绝具有反序列化 / 任意类加载 /
 * 本地文件读取语义的 URL 选项。</p>
 */
public final class JdbcConfigGuard {

    private JdbcConfigGuard() {
    }

    /** 允许的 JDBC 驱动类（按需在部署侧扩展） */
    private static final Set<String> ALLOWED_DRIVERS = Set.of(
            "com.mysql.cj.jdbc.Driver",
            "com.mysql.jdbc.Driver",
            "org.mariadb.jdbc.Driver",
            "org.postgresql.Driver",
            "oracle.jdbc.OracleDriver",
            "oracle.jdbc.driver.OracleDriver",
            "com.microsoft.sqlserver.jdbc.SQLServerDriver",
            "dm.jdbc.driver.DmDriver",
            "com.kingbase8.Driver",
            "com.huawei.gauss200.jdbc.Driver",
            "com.huawei.opengauss.jdbc.PgDriver");

    /** 允许的 JDBC URL 前缀（小写） */
    private static final Set<String> ALLOWED_URL_PREFIXES = Set.of(
            "jdbc:mysql:",
            "jdbc:mariadb:",
            "jdbc:postgresql:",
            "jdbc:oracle:",
            "jdbc:sqlserver:",
            "jdbc:dm:",
            "jdbc:kingbase8:",
            "jdbc:opengauss:");

    /**
     * 高危连接参数（统一小写、去掉下划线/连字符后比较）。
     * 覆盖 MySQL / MariaDB / PostgreSQL / SQL Server 上已知可导致反序列化、任意类加载、
     * 本地文件读取或连接器二次利用的选项。
     */
    private static final Set<String> FORBIDDEN_OPTIONS = Set.of(
            "autodeserialize",
            "statementinterceptors",
            "queryinterceptors",
            "connectionlifecycleinterceptors",
            "exceptioninterceptors",
            "propertiestransform",
            "socketfactory",
            "socketfactoryclass",
            "socketfactoryarg",
            "socketfactoryconstructorarg",
            "sslfactory",
            "sslfactoryarg",
            "authenticationplugins",
            "allowloadlocalinfile",
            "allowloadlocalinfileinpath",
            "allowurlinlocalinfile",
            "detectcustomcollations",
            "logger",
            "profiler");

    private static final Pattern ILLEGAL_CHARS = Pattern.compile("[\\x00-\\x20\\x7F]");

    /**
     * 校验 JDBC URL 与驱动类；不合法时抛出 {@link IllegalArgumentException}（消息可直接返回前端）。
     *
     * @param url         必填 JDBC URL
     * @param driverClass 可选驱动类名；为空时由 DriverManager 按 URL 自行选择
     */
    public static void validate(String url, String driverClass) {
        if (url == null || url.isBlank()) {
            throw new IllegalArgumentException("JDBC 数据源必须配置 url");
        }
        String trimmed = url.trim();
        if (trimmed.length() > 2048) {
            throw new IllegalArgumentException("JDBC url 过长");
        }
        if (ILLEGAL_CHARS.matcher(trimmed).find()) {
            throw new IllegalArgumentException("JDBC url 包含空白或控制字符");
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        boolean prefixOk = false;
        for (String prefix : ALLOWED_URL_PREFIXES) {
            if (lower.startsWith(prefix)) {
                prefixOk = true;
                break;
            }
        }
        if (!prefixOk) {
            throw new IllegalArgumentException("不支持的 JDBC URL 协议（仅允许 MySQL/MariaDB/PostgreSQL/Oracle/SQLServer/达梦/金仓/OpenGauss）");
        }

        // MySQL 使用 ?a=b&c=d，SQL Server 使用 ;key=value，统一按 [?&;] 拆分检查所有 key=value 选项
        for (String token : trimmed.split("[?&;]")) {
            int eq = token.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String rawName = token.substring(0, eq).trim();
            String decoded;
            try {
                decoded = URLDecoder.decode(rawName, StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("JDBC url 参数编码非法");
            }
            if (isForbiddenOption(rawName) || isForbiddenOption(decoded)) {
                throw new IllegalArgumentException("JDBC url 包含禁用参数: " + rawName);
            }
        }

        if (driverClass != null && !driverClass.isBlank()) {
            String d = driverClass.trim();
            if (!ALLOWED_DRIVERS.contains(d)) {
                throw new IllegalArgumentException("JDBC 驱动类不在白名单内: " + d);
            }
        }
    }

    private static boolean isForbiddenOption(String name) {
        if (name == null) {
            return false;
        }
        String normalized = name.trim().toLowerCase(Locale.ROOT)
                .replace("_", "").replace("-", "");
        return FORBIDDEN_OPTIONS.contains(normalized);
    }

    /** 供采集器在反射加载前再次确认驱动类（防止历史脏配置绕过保存校验） */
    public static boolean isAllowedDriver(String driverClass) {
        return driverClass != null && ALLOWED_DRIVERS.contains(driverClass.trim());
    }
}
