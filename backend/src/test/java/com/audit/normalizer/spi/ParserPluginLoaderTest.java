package com.audit.normalizer.spi;

import com.audit.normalizer.core.NormalizationEngine;
import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** 解析器 SPI：内置实现可通过责任链发现，外部插件按 order 插入且不覆盖内置解析器。 */
class ParserPluginLoaderTest {

    private static final LogParser FAKE = new LogParser() {
        @Override public String name() { return "e2e-spi-plugin"; }
        @Override public int order() { return -100; }
        @Override public double score(ParseContext context) { return 0; }
        @Override public ParseResult parse(ParseContext context) { return null; }
    };

    @Test
    void builtinParsersAreRegisteredAsSpi() {
        List<LogParser> parsers = NormalizationEngine.getInstance().parsers();
        assertTrue(parsers.size() >= 15, "内置解析器应全部走 SPI 责任链");
        assertTrue(parsers.stream().anyMatch(p -> "json".equals(p.name())));
        assertTrue(parsers.stream().anyMatch(p -> "syslog".equals(p.name())));
        assertTrue(parsers.stream().anyMatch(p -> "dp-template".equals(p.name())
                || p.name().startsWith("dp")));
    }

    @Test
    void pluginIsInsertedByOrderAndDuplicateNameIgnored() {
        NormalizationEngine.configurePlugins(List.of(FAKE));
        List<LogParser> first = NormalizationEngine.getInstance().parsers();
        assertSame(FAKE, first.get(0), "order=-100 的插件应排在最前");
        NormalizationEngine.configurePlugins(List.of(FAKE));
        long count = NormalizationEngine.getInstance().parsers().stream()
                .filter(p -> p.name().equals(FAKE.name())).count();
        assertEquals(1, count, "重复注册同名插件应被忽略，避免改变既有行为");
    }

    @Test
    void loaderWithoutConfiguredDirectoryIsNoop() {
        ParserPluginLoader loader = new ParserPluginLoader();
        ReflectionTestUtils.setField(loader, "pluginDir", "");
        ReflectionTestUtils.setField(loader, "allowedPackages", "com.audit.plugin.parser");
        assertDoesNotThrow(loader::load);
        ReflectionTestUtils.setField(loader, "pluginDir", "C:/definitely-not-exists-audit-parser-dir");
        assertDoesNotThrow(loader::load);
    }
}
