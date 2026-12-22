package com.audit.normalizer.spi;

import com.audit.normalizer.core.NormalizationEngine;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.ServiceLoader;

/**
 * 外部解析器插件加载器（默认关闭）。
 *
 * <p>安全边界：</p>
 * <ul>
 *   <li>只从本机 {@code audit.parser.plugin-dir} 目录加载 *.jar，不接受远程 URL 或类全限定名配置；</li>
 *   <li>插件类必须实现 {@link LogParser} 且包名匹配 {@code audit.parser.allowed-packages} 白名单前缀；</li>
 *   <li>不使用反射调用未知方法、不反序列化插件配置，只调用 SPI 接口方法；</li>
 *   <li>单个插件构造/加载异常只跳过该插件并记日志，不影响内置解析器。</li>
 * </ul>
 */
@Slf4j
@Component
public class ParserPluginLoader {

    @Value("${audit.parser.plugin-dir:}")
    private String pluginDir;

    @Value("${audit.parser.allowed-packages:com.audit.plugin.parser}")
    private String allowedPackages;

    /** ClassLoader 必须与插件实例同生命周期，字段持有避免被 GC 后懒加载失败 */
    private URLClassLoader pluginClassLoader;

    @PostConstruct
    public void load() {
        if (pluginDir == null || pluginDir.isBlank()) {
            log.info("解析器插件目录未配置，仅使用 {} 个内置 SPI 实现",
                    NormalizationEngine.getInstance().parsers().size());
            return;
        }
        Path dir = Path.of(pluginDir.trim()).toAbsolutePath().normalize();
        if (!Files.isDirectory(dir)) {
            log.warn("解析器插件目录不存在或不是目录，已忽略: {}", dir);
            return;
        }
        List<String> prefixes = new ArrayList<>();
        for (String p : allowedPackages.split(",")) {
            if (!p.isBlank()) prefixes.add(p.trim());
        }
        if (prefixes.isEmpty()) {
            log.warn("解析器插件白名单为空，拒绝加载插件: {}", dir);
            return;
        }
        List<URL> jars;
        try (var stream = Files.list(dir)) {
            jars = stream.filter(p -> p.getFileName().toString().endsWith(".jar"))
                    .map(p -> {
                        try {
                            return p.toUri().toURL();
                        } catch (Exception e) {
                            return null;
                        }
                    })
                    .filter(java.util.Objects::nonNull)
                    .toList();
        } catch (IOException e) {
            log.warn("扫描解析器插件目录失败: {}", e.getMessage());
            return;
        }
        if (jars.isEmpty()) {
            log.info("解析器插件目录无 jar，使用内置解析器");
            return;
        }
        pluginClassLoader = new URLClassLoader(jars.toArray(URL[]::new), getClass().getClassLoader());
        List<LogParser> accepted = new ArrayList<>();
        try {
            ServiceLoader<LogParser> loader = ServiceLoader.load(LogParser.class, pluginClassLoader);
            for (LogParser parser : loader) {
                String pkg = parser.getClass().getPackageName();
                if (!prefixes.stream().anyMatch(pkg::startsWith)) {
                    log.warn("拒绝解析器插件（包名不在白名单）: {}", parser.getClass().getName());
                    continue;
                }
                accepted.add(parser);
                log.info("解析器插件已加载: {} (order={})", parser.name(), parser.order());
            }
        } catch (Throwable t) {
            log.warn("解析器插件加载失败，已跳过全部插件: {}", t.getMessage());
        }
        NormalizationEngine.configurePlugins(accepted);
    }
}
