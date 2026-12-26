package com.audit.config;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CFG-01：启动期配置校验守卫测试。
 * 覆盖非法端口、非法 cron、非法 engine/role、非法 CIDR 必须抛异常并带中文参数名，合法配置通过。
 */
class ConfigSanityGuardTest {

    private static ConfigSanityGuard guard(String... kv) {
        MockEnvironment env = new MockEnvironment();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            env.setProperty(kv[i], kv[i + 1]);
        }
        return new ConfigSanityGuard(env);
    }

    @Test
    void defaultConfigPasses() {
        assertDoesNotThrow(() -> guard().validate());
    }

    @Test
    void validExplicitConfigPasses() {
        ConfigSanityGuard g = guard(
                "audit.role", "collector",
                "audit.search.engine", "elasticsearch",
                "netty.syslog.udp-port", "15140",
                "netty.syslog.tcp-port", "15141",
                "netty.syslog.tls-port", "6601",
                "netty.syslog.boss-threads", "2",
                "netty.syslog.worker-threads", "8",
                "netty.syslog.max-frame-length", "131072",
                "netty.syslog.bind-address", "10.0.0.5",
                "netty.syslog.allowed-sources", "10.0.0.0/8, 192.168.1.0/24, 2001:db8::/32, 127.0.0.1, ::1",
                "audit.netflow.enabled", "true",
                "audit.netflow.udp-port", "2055",
                "audit.netflow.bind-address", "::",
                "audit.netflow.allowed-sources", "10.1.0.0/16",
                "audit.netflow.max-packet-bytes", "1500",
                "audit.netflow.max-records-per-datagram", "200",
                "audit.search.es-rollover-cron", "0 5 1 * * ?",
                "audit.search.es-cleanup-cron", "0 35 1 * * ?",
                "audit.ueba.train-cron", "0 20 2 * * ?",
                "audit.lifecycle.archive-cron", "0 30 2 * * ?",
                "audit.security.trusted-proxies", "127.0.0.1,::1,10.0.0.0/8",
                "audit.security.idle-timeout-ms", "1800000",
                "audit.ueba.propagation-factor", "0.5",
                "audit.threat-intel.min-confidence", "70",
                "audit.lifecycle.capacity.warn-percent", "80",
                "audit.lifecycle.capacity.critical-percent", "90"
        );
        assertDoesNotThrow(g::validate);
    }

    @Test
    void invalidPortsThrowWithChineseParamName() {
        for (String key : List.of("netty.syslog.udp-port", "netty.syslog.tcp-port",
                "netty.syslog.tls-port", "audit.netflow.udp-port", "audit.lifecycle.backup.port",
                "server.port", "spring.data.redis.port")) {
            for (String bad : List.of("0", "65536", "-1", "abc")) {
                IllegalStateException ex = assertThrows(IllegalStateException.class,
                        () -> guard(key, bad).validate(), key + "=" + bad);
                assertTrue(ex.getMessage().contains(key), ex.getMessage());
                assertTrue(ex.getMessage().contains("端口"), ex.getMessage());
            }
        }
    }

    @Test
    void invalidCronThrowsWithChineseParamName() {
        for (String key : List.of("audit.search.es-rollover-cron", "audit.search.es-cleanup-cron",
                "audit.ueba.train-cron", "audit.lifecycle.archive-cron")) {
            for (String bad : List.of("not a cron", "0 0 25 * * ?", "", "   ")) {
                IllegalStateException ex = assertThrows(IllegalStateException.class,
                        () -> guard(key, bad).validate(), key + "=" + bad);
                assertTrue(ex.getMessage().contains(key), ex.getMessage());
                assertTrue(ex.getMessage().contains("cron"), ex.getMessage());
            }
        }
    }

    @Test
    void invalidEngineThrowsWithChineseParamName() {
        for (String bad : List.of("oracle", "es", "", "   ")) {
            IllegalStateException ex = assertThrows(IllegalStateException.class,
                    () -> guard("audit.search.engine", bad).validate(), bad);
            assertTrue(ex.getMessage().contains("audit.search.engine"), ex.getMessage());
            assertTrue(ex.getMessage().contains("检索引擎"), ex.getMessage());
        }
    }

    @Test
    void invalidRoleThrowsWithChineseParamName() {
        for (String bad : List.of("admin", "worker", "", "   ")) {
            IllegalStateException ex = assertThrows(IllegalStateException.class,
                    () -> guard("audit.role", bad).validate(), bad);
            assertTrue(ex.getMessage().contains("audit.role"), ex.getMessage());
            assertTrue(ex.getMessage().contains("进程角色"), ex.getMessage());
        }
    }

    @Test
    void invalidCidrThrowsWithChineseParamName() {
        for (String bad : List.of("10.0.0.0/33", "999.1.1.1", "not-an-ip", "10.0.0.1/8/9",
                "2001:db8::/129", "10.0.0.0/24,300.1.1.1", "::gg")) {
            IllegalStateException ex = assertThrows(IllegalStateException.class,
                    () -> guard("netty.syslog.allowed-sources", bad).validate(), bad);
            assertTrue(ex.getMessage().contains("netty.syslog.allowed-sources"), ex.getMessage());
            assertTrue(ex.getMessage().contains("可信源"), ex.getMessage());
        }
        for (String bad : List.of("0.0.0.0/33", "abc", "::/129")) {
            IllegalStateException ex = assertThrows(IllegalStateException.class,
                    () -> guard("audit.netflow.allowed-sources", bad).validate(), bad);
            assertTrue(ex.getMessage().contains("audit.netflow.allowed-sources"), ex.getMessage());
        }
        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> guard("audit.security.trusted-proxies", "localhost").validate());
        assertTrue(ex.getMessage().contains("audit.security.trusted-proxies"), ex.getMessage());
    }

    @Test
    void invalidThreadsBatchSizesAndRatiosThrow() {
        assertThrowsWithKey("netty.syslog.boss-threads", "0");
        assertThrowsWithKey("netty.syslog.boss-threads", "65");
        assertThrowsWithKey("netty.syslog.worker-threads", "0");
        assertThrowsWithKey("netty.syslog.worker-threads", "1000");
        assertThrowsWithKey("netty.syslog.max-frame-length", "0");
        assertThrowsWithKey("audit.netflow.max-packet-bytes", "70000");
        assertThrowsWithKey("audit.netflow.max-records-per-datagram", "0");
        assertThrowsWithKey("audit.search.es-bulk-size", "0");
        assertThrowsWithKey("audit.ingest.http.max-batch-records", "0");
        assertThrowsWithKey("audit.ingest.rate-limit-per-minute", "-1");
        assertThrowsWithKey("audit.lifecycle.gzip-level", "10");
        assertThrowsWithKey("audit.lifecycle.parallel-chunks", "0");
        assertThrowsWithKey("audit.security.idle-timeout-ms", "0");
        assertThrowsWithKey("audit.security.idle-timeout-ms", "-1");
        assertThrowsWithKey("audit.ueba.propagation-factor", "1.5");
        assertThrowsWithKey("audit.ueba.half-life-hours", "0");
        assertThrowsWithKey("audit.threat-intel.min-confidence", "101");
        assertThrowsWithKey("audit.soar.parallel-threads", "0");
        assertThrowsWithKey("audit.soar.cleanup-batch-size", "2001");
        assertThrowsWithKey("audit.soar.high-risk-required-approvals", "3");
        assertThrowsWithKey("audit.search.es-analyzer", "custom");
        assertThrowsWithKey("audit.search.es-scheme", "ftp");
        assertThrowsWithKey("audit.lifecycle.backup.type", "s3");
        assertThrowsWithKey("audit.storage.compression", "zip");
        assertThrowsWithKey("netty.syslog.bind-address", "not-an-ip");
        assertThrowsWithKey("audit.netflow.bind-address", "10.0.0.1/24");
    }

    @Test
    void invalidCapacityThresholdOrderThrows() {
        IllegalStateException ex = assertThrows(IllegalStateException.class, () -> guard(
                "audit.lifecycle.capacity.warn-percent", "95",
                "audit.lifecycle.capacity.critical-percent", "90").validate());
        assertTrue(ex.getMessage().contains("audit.lifecycle.capacity"), ex.getMessage());
    }

    @Test
    void emptyOptionalListsAreTolerated() {
        assertDoesNotThrow(() -> guard(
                "netty.syslog.allowed-sources", "",
                "audit.netflow.allowed-sources", "",
                "audit.security.trusted-proxies", "").validate());
    }

    private static void assertThrowsWithKey(String key, String value) {
        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> guard(key, value).validate(), key + "=" + value);
        assertTrue(ex.getMessage().contains(key), "异常信息应包含参数键 " + key + "，实际: " + ex.getMessage());
    }
}
