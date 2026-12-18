package com.audit.report;

import org.apache.poi.xwpf.usermodel.*;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.text.SimpleDateFormat;
import java.util.*;

/**
 * 服务端 Word(.docx) 合规报表生成器。
 * 复用 ReportDataService 的统一报表模型，输出可直接编辑、归档的正式报告。
 */
@Component
public class WordReportGenerator {

    private static final String[] LEVELS = {"", "信息(1级)", "低危(2级)", "中危(3级)", "高危(4级)", "严重(5级)"};

    public byte[] generate(String title, Map<String, Object> report) {
        try (XWPFDocument doc = new XWPFDocument(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            XWPFParagraph p = doc.createParagraph();
            p.setAlignment(ParagraphAlignment.CENTER);
            XWPFRun r = p.createRun();
            r.setText(title == null || title.isBlank() ? "安全审计报告" : title);
            r.setBold(true);
            r.setFontSize(20);
            r.setFontFamily("微软雅黑");

            p = doc.createParagraph();
            p.setAlignment(ParagraphAlignment.CENTER);
            r = p.createRun();
            r.setText("生成时间：" + fmt(report.get("generateTime")));
            r.setFontSize(9);
            r.setColor("808080");

            p = doc.createParagraph();
            p.setAlignment(ParagraphAlignment.CENTER);
            r = p.createRun();
            r.setText("统计周期：" + str(report.get("startTime")) + " ~ " + str(report.get("endTime")));
            r.setFontSize(9);
            r.setColor("808080");

            heading(doc, "一、审计概况");
            XWPFTable t = table(doc, new String[]{"指标", "数值"}, 2);
            setRow(t, 1, "日志总量", num(report.get("rangeLogCount"), 0) + " 条");
            setRow(t, 2, "安全告警", num(report.get("rangeAlertCount"), 0) + " 起");
            setRow(t, 3, "高危及以上", num(report.get("highCount"), 0) + " 起");
            setRow(t, 4, "待处置告警", num(report.get("pendingCount"), 0) + " 起");
            setRow(t, 5, "生效检测规则", num(report.get("ruleCount"), 0) + " 条");

            heading(doc, "二、威胁等级分布");
            List<Map<String, Object>> threats = list(report.get("threatDistribution"));
            if (threats.isEmpty()) {
                para(doc, "本统计周期内暂无威胁数据。");
            } else {
                XWPFTable tt = table(doc, new String[]{"威胁等级", "告警数量"}, threats.size());
                int i = 1;
                for (Map<String, Object> m : threats) {
                    int lv = (int) num(m.get("threatLevel"), 0);
                    setRow(tt, i++, lv >= 1 && lv <= 5 ? LEVELS[lv] : "等级" + lv, String.valueOf(num(m.get("cnt"), 0)) + " 起");
                }
            }

            heading(doc, "三、日志量趋势");
            List<Map<String, Object>> trend = list(report.get("trend"));
            if (trend.isEmpty()) {
                para(doc, "本统计周期内暂无日志趋势数据。");
            } else {
                int rows = Math.min(trend.size(), 31);
                XWPFTable tb = table(doc, new String[]{"时间桶", "日志量"}, rows);
                int i = 1;
                for (Map<String, Object> m : trend.subList(0, rows)) {
                    setRow(tb, i++, str(m.get("bucket")), String.valueOf(num(m.get("cnt"), 0)) + " 条");
                }
            }

            heading(doc, "四、事件类型与主要来源");
            writeNamed(doc, "事件类型 TOP10", list(report.get("eventCategories")));
            writeNamed(doc, "攻击来源 TOP10", list(report.get("topSources")));
            writeNamed(doc, "命中规则 TOP10", list(report.get("topRules")));

            heading(doc, "五、合规控制项符合性");
            List<Map<String, Object>> items = list(report.get("controlItems"));
            if (items.isEmpty()) {
                para(doc, "暂无控制项评估数据。");
            } else {
                XWPFTable tc = table(doc, new String[]{"控制域", "说明", "结果", "符合度"}, items.size());
                int i = 1;
                for (Map<String, Object> m : items) {
                    setRow(tc, i++, str(m.get("item")), str(m.get("desc")), str(m.get("result")),
                            num(m.get("score"), 0) + "%");
                }
            }

            heading(doc, "六、审计结论与建议");
            para(doc, str(report.get("conclusion")));
            para(doc, "说明：本报告由日志审计平台基于实时数据自动生成，适用于合规测评、安全汇报与事件复盘存档。");

            doc.write(out);
            return out.toByteArray();
        } catch (Exception e) {
            throw new IllegalStateException("Word 报表生成失败: " + e.getMessage(), e);
        }
    }

    /** 自定义报表通用表格导出 */
    public byte[] generateTable(String title, List<String> headers, List<Map<String, Object>> rows, String note) {
        try (XWPFDocument doc = new XWPFDocument(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            XWPFParagraph p = doc.createParagraph();
            p.setAlignment(ParagraphAlignment.CENTER);
            XWPFRun r = p.createRun();
            r.setText(title == null || title.isBlank() ? "自定义审计报表" : title);
            r.setBold(true);
            r.setFontSize(18);
            r.setFontFamily("微软雅黑");

            para(doc, "生成时间：" + new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date()));
            XWPFTable t = table(doc, headers.toArray(String[]::new), rows.size());
            int i = 1;
            for (Map<String, Object> row : rows) {
                String[] vals = new String[headers.size()];
                for (int j = 0; j < headers.size(); j++) vals[j] = str(row.get(headers.get(j)));
                setRow(t, i++, vals);
            }
            if (note != null && !note.isBlank()) para(doc, note);
            doc.write(out);
            return out.toByteArray();
        } catch (Exception e) {
            throw new IllegalStateException("自定义报表 Word 导出失败: " + e.getMessage(), e);
        }
    }

    private void writeNamed(XWPFDocument doc, String title, List<Map<String, Object>> rows) {
        para(doc, title + "：");
        if (rows.isEmpty()) {
            para(doc, "  暂无数据。");
            return;
        }
        XWPFTable t = table(doc, new String[]{"名称", "数量"}, Math.min(rows.size(), 10));
        int i = 1;
        for (Map<String, Object> m : rows.subList(0, Math.min(rows.size(), 10))) {
            setRow(t, i++, str(m.get("name")), String.valueOf(num(m.get("cnt"), 0)));
        }
    }

    private static void heading(XWPFDocument doc, String text) {
        XWPFParagraph p = doc.createParagraph();
        XWPFRun r = p.createRun();
        r.setText(text);
        r.setBold(true);
        r.setFontSize(14);
        r.setFontFamily("微软雅黑");
        r.setColor("1A2B4A");
    }

    private static void para(XWPFDocument doc, String text) {
        XWPFParagraph p = doc.createParagraph();
        XWPFRun r = p.createRun();
        r.setText(text);
        r.setFontSize(10.5F);
        r.setFontFamily("宋体");
    }

    private static XWPFTable table(XWPFDocument doc, String[] headers, int rows) {
        XWPFTable t = doc.createTable(Math.max(rows + 1, 2), headers.length);
        for (int i = 0; i < headers.length; i++) {
            XWPFTableCell cell = t.getRow(0).getCell(i);
            cell.setText(headers[i]);
            for (XWPFParagraph p : cell.getParagraphs()) {
                for (XWPFRun run : p.getRuns()) {
                    run.setBold(true);
                    run.setFontFamily("微软雅黑");
                }
            }
        }
        return t;
    }

    private static void setRow(XWPFTable t, int row, String... values) {
        if (row >= t.getRows().size() || row < 1) return;
        XWPFTableRow r = t.getRow(row);
        for (int i = 0; i < values.length && i < r.getTableCells().size(); i++) {
            r.getCell(i).setText(values[i]);
        }
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Object o) {
        return o instanceof List<?> l ? (List<Map<String, Object>>) l : List.of();
    }

    private static String fmt(Object o) {
        if (o instanceof Date d) return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(d);
        return str(o);
    }

    private static String str(Object o) { return o == null ? "" : String.valueOf(o); }

    private static long num(Object o, long def) {
        if (o instanceof Number n) return n.longValue();
        try { return o == null ? def : Long.parseLong(String.valueOf(o)); }
        catch (Exception e) { return def; }
    }
}
