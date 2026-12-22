package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** R5 保存的检索：管道语句 + 基础检索条件 JSON。 */
@Data
public class SavedSearch implements Serializable {
    private Long id;
    private String name;
    private String pipeQuery;
    private String queryJson;
    private String createdBy;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Integer deleted;
}
