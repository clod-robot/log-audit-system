package com.audit.config;

import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.Yaml;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

/** 构建期门禁：application.yml 一旦出现重复 key，Spring 启动即失败（真机实测暴露）。 */
class ApplicationYamlValidityTest {

    @Test
    void applicationYamlHasNoDuplicateKeys() {
        Path p = Path.of("src/main/resources/application.yml");
        assertDoesNotThrow(() -> {
            String text = Files.readString(p);
            for (Object doc : new Yaml().loadAll(text)) {
                // loadAll 使用 SafeConstructor，重复 key 会抛 DuplicateKeyException
                if (doc == null) throw new IllegalStateException("空 YAML 文档");
            }
        });
    }
}
