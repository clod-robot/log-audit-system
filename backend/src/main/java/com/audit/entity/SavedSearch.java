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
    /** 创建者数据范围快照（ALL/NODE/SELF），用于对象级授权 */
    private String creatorScope;
    /** 创建者所属节点编码快照（NODE 范围对象归属） */
    private String nodeCode;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Integer deleted;
}
