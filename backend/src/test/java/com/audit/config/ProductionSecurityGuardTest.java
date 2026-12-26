package com.audit.config;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 回归测试：生产环境必须 fail-closed 校验关键安全配置，开发环境不阻断；
 * 任意包含 prod 的 profile 组合（含大小写/顺序）都必须触发守卫。
 */
class ProductionSecurityGuardTest {

    private static ProductionSecurityGuard guard(String profiles, String syslog, String enroll,
                                                 String cors, String roots) {
        return guard(profiles, syslog, enroll, cors, roots, false, "");
    }

    private static ProductionSecurityGuard guard(String profiles, String syslog, String enroll,
                                                 String cors, String roots,
                                                 boolean netflowEnabled, String netflowSources) {
        MockEnvironment env = new MockEnvironment();
        if (profiles != null && !profiles.isBlank()) {
            env.setActiveProfiles(profiles.split(","));
        }
        return new ProductionSecurityGuard(env, syslog, enroll, cors, roots, netflowEnabled, netflowSources);
    }

    @Test
    void devProfileNeverBlocks() {
        assertDoesNotThrow(() -> guard("dev", "", "", "", "").validate());
        assertDoesNotThrow(() -> guard("test", "", "", "", "").validate());
    }

    @Test
    void prodProfileRequiresSyslogEnrollAndCors() {
        ProductionSecurityGuard complete = guard("prod", "192.168.0.0/16", "enroll-secret", "https://audit.example.com", "/data");
        assertDoesNotThrow(complete::validate);

        assertThrows(IllegalStateException.class,
                () -> guard("prod", "", "enroll-secret", "https://audit.example.com", "/data").validate());
        assertThrows(IllegalStateException.class,
                () -> guard("prod", "192.168.0.0/16", "", "https://audit.example.com", "/data").validate());
        assertThrows(IllegalStateException.class,
                () -> guard("prod", "192.168.0.0/16", "enroll-secret", "", "/data").validate());
    }

    @Test
    void prodProfileTreatsBlankAsMissing() {
        assertThrows(IllegalStateException.class,
                () -> guard("prod", "   ", "enroll-secret", "https://audit.example.com", "/data").validate());
    }

    @Test
    void prodProfileCombinationsCannotBypassGuard() {
        for (String profiles : new String[]{"prod,metrics", "metrics,prod", "PROD", "Prod"}) {
            assertTrue(guard(profiles, "", "e", "https://a.example.com", "/data").isProd(), profiles);
            assertThrows(IllegalStateException.class,
                    () -> guard(profiles, "", "e", "https://a.example.com", "/data").validate(), profiles);
        }
    }

    @Test
    void prodNetflowRequiresTrustedSources() {
        assertThrows(IllegalStateException.class,
                () -> guard("prod", "10.0.0.0/8", "e", "https://a.example.com", "/data", true, "").validate());
        assertThrows(IllegalStateException.class,
                () -> guard("prod", "10.0.0.0/8", "e", "https://a.example.com", "/data", true, "0.0.0.0/0").validate());
        assertDoesNotThrow(
                () -> guard("prod", "10.0.0.0/8", "e", "https://a.example.com", "/data", true, "10.0.0.0/8").validate());
        assertDoesNotThrow(
                () -> guard("prod", "10.0.0.0/8", "e", "https://a.example.com", "/data", false, "").validate());
    }

    @Test
    void volumeRootsReadsLifecycleConfigPath() {
        // 真实配置路径为 audit.lifecycle.allowed-volume-roots；字段由 @Value 绑定该路径
        ProductionSecurityGuard g = guard("prod", "10.0.0.0/8", "e", "https://a.example.com", "/data");
        assertDoesNotThrow(g::validate);
    }
}
