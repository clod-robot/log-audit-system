package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** R5 定时检索：绑定保存的检索，按 cron 执行；next_run_at + 租约由条件更新抢占。 */
@Data
public class ScheduledSearch implements Serializable {
    private Long id;
    private Long savedId;
    private String name;
    private String cron;
    private Integer enabled;
    /** ALERT=命中生成告警 / NONE=仅留痕 */
    private String notifyMode;
    private String owner;
    /** 创建者数据范围快照（ALL/NODE/SELF） */
    private String creatorScope;
    /** 创建者所属节点编码快照 */
    private String nodeCode;
    private LocalDateTime nextRunAt;
    private LocalDateTime lastRunAt;
    /** BUG-01：租约截止时间，执行中/崩溃后到期可被重新抢占 */
    private LocalDateTime leaseUntil;
    /** BUG-01：本次抢占令牌，finish 必须匹配 */
    private String claimToken;
    /** BUG-01：乐观版本号 */
    private Integer version;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Integer deleted;
}
