package com.audit.mapper;

import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import org.xml.sax.SAXParseException;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 构建期门禁：校验 resources/mapper 下所有 MyBatis XML 均为良构 XML。
 * <p>历史问题：SQL 注释或字符串里出现裸 {@code &}（如 'C&C通信'）会让 Spring 启动时
 * 解析 mapper 失败，而纯单元测试（不启动 SqlSessionFactory）发现不了，只有部署后才暴露。
 * 这里用 JDK 自带 DOM 解析器离线扫描，把这类问题拦在测试阶段。</p>
 */
class MapperXmlValidityTest {

    @Test
    void allMapperXmlFilesAreWellFormed() throws Exception {
        Path dir = Path.of("src/main/resources/mapper");
        assertTrue(Files.isDirectory(dir), "mapper 目录应存在: " + dir.toAbsolutePath());

        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // mapper 文件带 <!DOCTYPE mapper ...>，保留 DOCTYPE 但不加载外部 DTD、不禁用实体解析
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setNamespaceAware(false);

        List<String> failures = new ArrayList<>();
        int count = 0;
        try (Stream<Path> files = Files.list(dir)) {
            List<Path> xmls = files.filter(p -> p.getFileName().toString().endsWith(".xml")).sorted().toList();
            for (Path xml : xmls) {
                count++;
                DocumentBuilder builder = factory.newDocumentBuilder();
                // 外部 DTD 一律返回空内容，避免离线环境尝试联网
                builder.setEntityResolver((publicId, systemId) -> new InputSource(new java.io.StringReader("")));
                builder.setErrorHandler(new org.xml.sax.ErrorHandler() {
                    @Override
                    public void warning(SAXParseException e) {
                        // 忽略警告
                    }

                    @Override
                    public void error(SAXParseException e) throws SAXParseException {
                        throw e;
                    }

                    @Override
                    public void fatalError(SAXParseException e) throws SAXParseException {
                        throw e;
                    }
                });
                try (InputStream in = Files.newInputStream(xml)) {
                    Document doc = builder.parse(new InputSource(in));
                    if (doc.getDocumentElement() == null || !"mapper".equals(doc.getDocumentElement().getTagName())) {
                        failures.add(xml.getFileName() + ": 根元素应为 <mapper>");
                    }
                } catch (SAXParseException e) {
                    failures.add(xml.getFileName() + " 第 " + e.getLineNumber() + " 行第 " + e.getColumnNumber()
                            + " 列: " + e.getMessage());
                } catch (Exception e) {
                    failures.add(xml.getFileName() + ": " + e.getMessage());
                }
            }
        }
        assertTrue(count > 0, "应至少扫描到一个 mapper XML");
        assertTrue(failures.isEmpty(), "以下 MyBatis XML 不是良构 XML（常见原因：裸 & 未写成 &amp;）:\n"
                + String.join("\n", failures));
    }

    /** R5 回归：手写/生成 XML 时容易把 #{...} 写成 "# {...}"，MyBatis 会原样发成非法 SQL */
    @Test
    void allParameterPlaceholdersAreConcatenated() throws Exception {
        Path dir = Path.of("src/main/resources/mapper");
        List<String> failures = new ArrayList<>();
        try (Stream<Path> files = Files.list(dir)) {
            for (Path xml : files.filter(p -> p.getFileName().toString().endsWith(".xml")).sorted().toList()) {
                String text = Files.readString(xml);
                if (text.contains("# {")) {
                    failures.add(xml.getFileName() + " 含非法占位符 '# {'（应为 '#{'）");
                }
            }
        }
        assertTrue(failures.isEmpty(), "MyBatis 参数占位符门禁失败:\n" + String.join("\n", failures));
    }
}
