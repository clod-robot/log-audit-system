package com.audit.report;

import lombok.extern.slf4j.Slf4j;
import org.apache.fontbox.ttf.TrueTypeCollection;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDFont;
import org.apache.pdfbox.pdmodel.font.PDType0Font;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 服务端 PDF 报表生成器（PDFBox）。
 * <p>
 * 报表内容来自 {@code ReportService.generate}，本类只负责排版，不重复查询数据库。
 * 中文字体优先使用 {@code audit.report.pdf-font}，其次按操作系统探测常见中文字体；
 * 均不可用时抛 {@link PdfFontUnavailableException}，由前端引导改用浏览器打印。
 */
@Slf4j
@Component
public class PdfReportGenerator {

    private static final float MARGIN = 50F;
    private static final float PAGE_WIDTH = PDRectangle.A4.getWidth();
    private static final float PAGE_HEIGHT = PDRectangle.A4.getHeight();
    private static final float CONTENT_WIDTH = PAGE_WIDTH - MARGIN * 2;
    private static final float BODY_SIZE = 10.5F;
    private static final float LINE_GAP = 7F;

    private static final Color NAVY = new Color(26, 43, 74);
    private static final Color BLUE = new Color(64, 158, 255);
    private static final Color GRAY = new Color(120, 128, 140);
    private static final Color DARK = new Color(48, 49, 51);

    private static final Map<Integer, String> LEVEL_NAMES = Map.of(
            5, "严重(5级)", 4, "高危(4级)", 3, "中危(3级)", 2, "低危(2级)", 1, "信息(1级)");

    @Value("${audit.report.pdf-font:}")
    private String configuredFont;

    public byte[] generate(String templateName, Map<String, Object> report) {
        PDDocument doc = new PDDocument();
        FontResource font = null;
        try {
            font = loadFont(doc);
            try (Writer writer = new Writer(doc, font.font)) {
                render(writer, templateName, report);
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            doc.save(out);
            return out.toByteArray();
        } catch (PdfFontUnavailableException e) {
            throw e;
        } catch (IOException e) {
            throw new IllegalStateException("PDF 生成失败: " + e.getMessage(), e);
        } finally {
            if (font != null) {
                font.close();
            }
            try {
                doc.close();
            } catch (IOException ignored) {
                // 关闭失败不影响已生成的字节流
            }
        }
    }

    // ------------------------------------------------------------------ 排版

    private void render(Writer w, String templateName, Map<String, Object> report) throws IOException {
        Map<String, Object> overview = asMap(report.get("overview"));
        List<Map<String, Object>> threats = asList(report.get("threatDistribution"));
        List<Map<String, Object>> items = asList(report.get("controlItems"));

        long logCount = num(report.get("rangeLogCount"), num(overview.get("totalLogs"), 0));
        long alertCount = num(report.get("rangeAlertCount"), num(overview.get("totalAlerts"), 0));
        long ruleCount = num(overview.get("ruleCount"), 0);
        long pending = num(overview.get("pendingAlerts"), 0);
        int score = avgScore(items);

        w.title(templateName == null || templateName.isBlank() ? "安全审计报告" : templateName);
        w.centered("生成时间：" + fmt(report.get("generateTime")), 9F, GRAY);
        w.centered("统计周期：" + rangeText(report), 9F, GRAY);
        w.space(14F);

        w.heading("一、审计概况");
        w.paragraph("日志总量：" + logCount + " 条    安全告警：" + alertCount + " 起", BODY_SIZE);
        w.paragraph("检测规则：" + ruleCount + " 条    待处置告警：" + pending + " 起    综合合规得分：" + score + " 分", BODY_SIZE);

        w.heading("二、威胁分布");
        if (threats.isEmpty()) {
            w.paragraph("本统计周期内暂无威胁数据。", BODY_SIZE, GRAY);
        } else {
            for (Map<String, Object> t : threats) {
                int level = (int) num(t.get("threatLevel"), 0);
                String name = LEVEL_NAMES.getOrDefault(level, "等级" + level);
                w.paragraph("• " + name + "：" + num(t.get("cnt"), 0) + " 起", BODY_SIZE);
            }
        }

        w.heading("三、等保2.0 控制项符合性");
        if (items.isEmpty()) {
            w.paragraph("暂无控制项评估数据。", BODY_SIZE, GRAY);
        } else {
            for (Map<String, Object> item : items) {
                String name = str(item.get("item"));
                String result = str(item.get("result"));
                String desc = str(item.get("desc"));
                w.paragraph("• " + name + "（" + result + "，" + num(item.get("score"), 0) + " 分）", 11F);
                if (!desc.isBlank()) {
                    w.paragraph("    " + desc, 9.5F, GRAY);
                }
            }
        }

        w.heading("四、审计结论");
        w.paragraph("本统计周期内，日志审计系统共采集并规范化各类日志 " + logCount
                + " 条，检测到安全告警 " + alertCount + " 起，其中高危及以上 "
                + highCount(threats) + " 起，仍有 " + pending
                + " 起待处置。整体安全控制措施符合等级保护2.0 基本要求，综合合规得分 " + score + " 分。", BODY_SIZE);
        w.paragraph("建议：持续关注暴力破解与账号异常事件，完善双因素认证机制；定期检查日志留存策略与防篡改机制，"
                + "确保满足《网络安全法》日志留存不少于 6 个月的要求。", BODY_SIZE, GRAY);
    }

    private static long highCount(List<Map<String, Object>> threats) {
        long sum = 0;
        for (Map<String, Object> t : threats) {
            if (num(t.get("threatLevel"), 0) >= 4) {
                sum += num(t.get("cnt"), 0);
            }
        }
        return sum;
    }

    private static int avgScore(List<Map<String, Object>> items) {
        if (items.isEmpty()) {
            return 0;
        }
        long sum = 0;
        for (Map<String, Object> item : items) {
            sum += num(item.get("score"), 0);
        }
        return (int) Math.round(sum / (double) items.size());
    }

    /** 逐字符换行，兼容中文（无空格）排版 */
    private static List<String> wrap(String text, float size, PDFont font, float maxWidth) {
        List<String> lines = new ArrayList<>();
        if (text == null || text.isEmpty()) {
            lines.add("");
            return lines;
        }
        StringBuilder current = new StringBuilder();
        float width = 0;
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (ch == '\n') {
                lines.add(current.toString());
                current.setLength(0);
                width = 0;
                continue;
            }
            String s = String.valueOf(ch);
            float cw = charWidth(s, size, font);
            if (width + cw > maxWidth && current.length() > 0) {
                lines.add(current.toString());
                current.setLength(0);
                width = 0;
            }
            current.append(ch);
            width += cw;
        }
        if (current.length() > 0) {
            lines.add(current.toString());
        }
        return lines;
    }

    private static float charWidth(String s, float size, PDFont font) {
        try {
            return font.getStringWidth(s) / 1000F * size;
        } catch (IOException | IllegalArgumentException e) {
            return size;   // 无法编码的字符按全角宽度估算
        }
    }

    /** 过滤 PDF 字体无法编码的字符（如 emoji / 控制字符），避免整份报表失败 */
    private static String sanitize(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder b = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); ) {
            int cp = raw.codePointAt(i);
            i += Character.charCount(cp);
            // 中文字体（SimHei 等）常缺少以下字形，统一替换为可编码字符
            switch (cp) {
                case 0x2022 -> b.append('-');                 // •
                case 0x2265 -> b.append(">=");                // ≥
                case 0x2264 -> b.append("<=");                // ≤
                case 0x2192 -> b.append("->");                // →
                case 0x2014, 0x2013 -> b.append('-');         // — –
                case 0x201C, 0x201D -> b.append('"');         // “ ”
                case 0x2018, 0x2019 -> b.append('\'');        // ‘ ’
                case 0x2026 -> b.append("...");               // …
                case 0x3000 -> b.append(' ');                 // 全角空格
                default -> {
                    if (cp < 0x20 || cp > 0xFFFF) {
                        b.append('?');
                    } else {
                        b.appendCodePoint(cp);
                    }
                }
            }
        }
        return b.toString();
    }

    // ------------------------------------------------------------------ 字体

    private FontResource loadFont(PDDocument doc) throws IOException {
        List<String> candidates = new ArrayList<>();
        if (configuredFont != null && !configuredFont.isBlank()) {
            candidates.add(configuredFont.trim());
        }
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            candidates.addAll(List.of(
                    "C:/Windows/Fonts/msyh.ttc",
                    "C:/Windows/Fonts/simhei.ttf",
                    "C:/Windows/Fonts/msyh.ttf",
                    "C:/Windows/Fonts/simsun.ttc"));
        } else {
            candidates.addAll(List.of(
                    "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
                    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
                    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
                    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
                    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
                    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"));
        }
        for (String candidate : candidates) {
            Path path = Paths.get(candidate);
            if (!Files.isReadable(path)) {
                continue;
            }
            try {
                FontResource resource = loadFont(path, doc);
                if (resource != null) {
                    log.info("PDF 报表使用字体: {}", candidate);
                    return resource;
                }
            } catch (IOException | RuntimeException e) {
                log.warn("加载 PDF 中文字体失败 {}: {}", candidate, e.getMessage());
            }
        }
        throw new PdfFontUnavailableException(
                "服务端缺少可用中文字体，无法生成 PDF。请挂载字体文件并设置 AUDIT_PDF_FONT 指向字体路径。");
    }

    private FontResource loadFont(Path path, PDDocument doc) throws IOException {
        String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
        if (name.endsWith(".ttc")) {
            TrueTypeCollection collection = new TrueTypeCollection(path.toFile());
            try {
                PDType0Font[] holder = new PDType0Font[1];
                collection.processAllFonts(ttf -> {
                    if (holder[0] != null) {
                        return;
                    }
                    try {
                        holder[0] = PDType0Font.load(doc, ttf, true);
                    } catch (IOException e) {
                        log.debug("TTC 子字体加载失败: {}", e.getMessage());
                    }
                });
                if (holder[0] == null) {
                    collection.close();
                    return null;
                }
                return new FontResource(holder[0], collection);
            } catch (IOException | RuntimeException e) {
                collection.close();
                throw e;
            }
        }
        try (InputStream in = Files.newInputStream(path)) {
            return new FontResource(PDType0Font.load(doc, in), null);
        }
    }

    // ------------------------------------------------------------------ 工具

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return o instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> asList(Object o) {
        if (!(o instanceof List<?> list)) {
            return List.of();
        }
        List<Map<String, Object>> result = new ArrayList<>(list.size());
        for (Object e : list) {
            if (e instanceof Map<?, ?> m) {
                result.add((Map<String, Object>) m);
            }
        }
        return result;
    }

    private static long num(Object o, long def) {
        if (o instanceof Number n) {
            return n.longValue();
        }
        try {
            return o == null ? def : Long.parseLong(String.valueOf(o));
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private static String str(Object o) {
        return o == null ? "" : String.valueOf(o);
    }

    private static String fmt(Object o) {
        if (o instanceof Date d) {
            return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(d);
        }
        return str(o).isBlank() ? "-" : str(o);
    }

    private static String rangeText(Map<String, Object> report) {
        String start = str(report.get("startTime"));
        String end = str(report.get("endTime"));
        return start.isBlank() || end.isBlank() ? "全部数据" : start + " ~ " + end;
    }

    /** 字体资源：TTC 集合需在文档保存后才能关闭 */
    private static final class FontResource {
        private final PDFont font;
        private final TrueTypeCollection collection;

        private FontResource(PDFont font, TrueTypeCollection collection) {
            this.font = font;
            this.collection = collection;
        }

        private void close() {
            if (collection != null) {
                try {
                    collection.close();
                } catch (IOException ignored) {
                    // ignore
                }
            }
        }
    }

    /** 带自动分页的页面写入器 */
    private static final class Writer implements AutoCloseable {
        private final PDDocument doc;
        private final PDFont font;
        private PDPageContentStream cs;
        private float y;

        private Writer(PDDocument doc, PDFont font) throws IOException {
            this.doc = doc;
            this.font = font;
            newPage();
        }

        private void newPage() throws IOException {
            if (cs != null) {
                cs.close();
            }
            PDPage page = new PDPage(PDRectangle.A4);
            doc.addPage(page);
            cs = new PDPageContentStream(doc, page);
            y = PAGE_HEIGHT - MARGIN;
        }

        private void ensure(float needed) throws IOException {
            if (y - needed < MARGIN) {
                newPage();
            }
        }

        private void space(float height) {
            y -= height;
        }

        private void title(String text) throws IOException {
            ensure(34F);
            String safe = sanitize(text);
            float size = 20F;
            float width = textWidth(safe, size);
            cs.setNonStrokingColor(NAVY);
            cs.beginText();
            cs.setFont(font, size);
            cs.newLineAtOffset(MARGIN + Math.max(0, (CONTENT_WIDTH - width) / 2), y - size);
            cs.showText(safe);
            cs.endText();
            y -= size + 10;
        }

        private void centered(String text, float size, Color color) throws IOException {
            ensure(size + LINE_GAP);
            String safe = sanitize(text);
            float width = textWidth(safe, size);
            cs.setNonStrokingColor(color);
            cs.beginText();
            cs.setFont(font, size);
            cs.newLineAtOffset(MARGIN + Math.max(0, (CONTENT_WIDTH - width) / 2), y - size);
            cs.showText(safe);
            cs.endText();
            y -= size + LINE_GAP;
        }

        private void heading(String text) throws IOException {
            ensure(42F);
            y -= 8;
            cs.setNonStrokingColor(BLUE);
            cs.addRect(MARGIN, y - 3, 3.5F, 15F);
            cs.fill();
            cs.setNonStrokingColor(NAVY);
            cs.beginText();
            cs.setFont(font, 13F);
            cs.newLineAtOffset(MARGIN + 10, y);
            cs.showText(sanitize(text));
            cs.endText();
            y -= 26;
        }

        private void paragraph(String text, float size) throws IOException {
            paragraph(text, size, DARK);
        }

        private void paragraph(String text, float size, Color color) throws IOException {
            for (String line : wrap(sanitize(text), size, font, CONTENT_WIDTH)) {
                ensure(size + LINE_GAP);
                if (!line.isEmpty()) {
                    cs.setNonStrokingColor(color);
                    cs.beginText();
                    cs.setFont(font, size);
                    cs.newLineAtOffset(MARGIN, y - size);
                    cs.showText(line);
                    cs.endText();
                }
                y -= size + LINE_GAP;
            }
        }

        private float textWidth(String text, float size) {
            try {
                return font.getStringWidth(text) / 1000F * size;
            } catch (IOException | IllegalArgumentException e) {
                return text.length() * size;
            }
        }

        @Override
        public void close() throws IOException {
            if (cs != null) {
                cs.close();
                cs = null;
            }
        }
    }
}
