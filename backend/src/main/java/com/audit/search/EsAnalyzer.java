package com.audit.search;

/**
 * ES 中文分词器选项（索引级、不可原地修改，切换需重建索引后原子切别名）。
 *
 * <p>前三种均为"可配置分词器"架构下的合法取值：</p>
 * <ul>
 *   <li>{@link #NGRAM}：内置 ngram（1~2 gram），无需任何插件，子串召回高，但词级精度低；
 *       例如搜"数据库"可能命中"数据仓库"。</li>
 *   <li>{@link #IK_SMART}：IK 智能分词（需在 ES 节点安装 analysis-ik 插件），粗粒度词级切分，
 *       精度高但召回相对低。</li>
 *   <li>{@link #IK_MAX_WORD}：IK 最细粒度分词（需插件），召回优先。</li>
 * </ul>
 *
 * <p>枚举的 {@code code} 即配置值与对外接口值；{@link #requiresIkPlugin()} 用于在
 * 重建前校验插件是否已安装，避免盲建索引失败。</p>
 */
public enum EsAnalyzer {

    NGRAM("ngram", "内置 ngram（1~2gram，无需插件，子串召回高）", false),
    IK_SMART("ik_smart", "IK 智能分词（需安装 analysis-ik，词级精度高）", true),
    IK_MAX_WORD("ik_max_word", "IK 最细粒度分词（需安装 analysis-ik，召回优先）", true);

    /** 索引内 ngram 自定义分析器名（仅 NGRAM 模式使用；IK 模式直接引用 IK 内置分析器名） */
    public static final String NGRAM_ANALYZER_NAME = "audit_text";
    /** ngram 自定义 tokenizer 名 */
    public static final String NGRAM_TOKENIZER_NAME = "audit_ngram_tok";

    private final String code;
    private final String label;
    private final boolean requiresIkPlugin;

    EsAnalyzer(String code, String label, boolean requiresIkPlugin) {
        this.code = code;
        this.label = label;
        this.requiresIkPlugin = requiresIkPlugin;
    }

    public String code() {
        return code;
    }

    public String label() {
        return label;
    }

    public boolean requiresIkPlugin() {
        return requiresIkPlugin;
    }

    /**
     * 解析配置/请求里的分词器编码。
     * 空白按默认 {@link #NGRAM} 处理；非法值抛出 IllegalArgumentException（由接口返回 400）。
     */
    public static EsAnalyzer parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return NGRAM;
        }
        String s = raw.trim().toLowerCase();
        for (EsAnalyzer a : values()) {
            if (a.code.equals(s)) {
                return a;
            }
        }
        throw new IllegalArgumentException("不支持的分词器: " + raw + "（可选: ngram, ik_smart, ik_max_word）");
    }

    /** 宽松解析：无法识别返回 null（用于从索引元数据反推，不抛异常） */
    public static EsAnalyzer parseOrNull(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String s = raw.trim().toLowerCase();
        for (EsAnalyzer a : values()) {
            if (a.code.equals(s)) {
                return a;
            }
        }
        return null;
    }

    /**
     * 从物理索引名反推分词器：命名规则为 {@code {alias}-{analyzer}-{timestamp}}。
     * 用于 settings 无法解析时的兜底（例如 IK 直接引用内置分析器、settings 内无自定义分析器块）。
     */
    public static EsAnalyzer fromIndexName(String indexName) {
        if (indexName == null) {
            return null;
        }
        String s = indexName.toLowerCase();
        // 先匹配更长的编码，避免前缀歧义
        for (EsAnalyzer a : values()) {
            if (s.contains("-" + a.code + "-") || s.endsWith("-" + a.code)) {
                return a;
            }
        }
        return null;
    }
}
