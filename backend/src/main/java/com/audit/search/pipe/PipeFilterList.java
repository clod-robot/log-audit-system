package com.audit.search.pipe;

import java.util.ArrayList;
import java.util.Collection;

/**
 * 管道过滤条件下推载体。
 *
 * <p>Mapper 接口签名保持不变（参数仍为 {@code filters} 列表），在其上附带 sort/top/head 下推信息，
 * 由 {@code AuditLogMapper.xml} 通过白名单 {@code <choose>} 映射为固定列名与 ASC/DESC，
 * 用户输入不会以 {@code ${}} 拼进 SQL。</p>
 */
public final class PipeFilterList extends ArrayList<PipeModel.Condition> {

    private final String sortField;
    private final boolean sortDesc;

    public PipeFilterList(Collection<PipeModel.Condition> filters, String sortField, boolean sortDesc) {
        super(filters == null ? java.util.List.of() : filters);
        this.sortField = sortField;
        this.sortDesc = sortDesc;
    }

    /** 排序字段（逻辑字段名或 count/metric/field 别名），null 表示使用默认排序 */
    public String getSortField() {
        return sortField;
    }

    public boolean isSortDesc() {
        return sortDesc;
    }
}
