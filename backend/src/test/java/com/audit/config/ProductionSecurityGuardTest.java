package com.audit.config;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 回归测试：生产环境必须 fail-closed 校验关键安全配置，开发环境不阻断。
 */
class ProductionSecurityGuardTest {

    private static ProductionSecurityGuard guard(String profile, String syslog, String enroll,
                                                 String cors, String roots) throws Exception {
        ProductionSecurityGuard g = new ProductionSecurityGuard();
        set(g, "activeProfile", profile);
        set(g, "syslogAllowedSources", syslog);
        set(g, "enrollToken", enroll);
        set(g, "corsOrigins", cors);
        set(g, "volumeRoots", roots);
        return g;
    }

    private static void set(Object target, String field, Object value) throws Exception {
        Field f = ProductionSecurityGuard.class.getDeclaredField(field);
        f.setAccessible(true);
        f.set(target, value);
    }

    @Test
    void devProfileNeverBlocks() throws Exception {
        assertDoesNotThrow(() -> guard("dev", "", "", "", "").validate());
        assertDoesNotThrow(() -> guard("test", "", "", "", "").validate());
    }

    @Test
    void prodProfileRequiresSyslogEnrollAndCors() throws Exception {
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
    void prodProfileTreatsBlankAsMissing() throws Exception {
        assertThrows(IllegalStateException.class,
                () -> guard("prod", "   ", "enroll-secret", "https://audit.example.com", "/data").validate());
    }
}
