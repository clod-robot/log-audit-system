package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** R5 定时检索：绑定保存的检索，按 cron 执行；next_run_at 由条件更新抢占。 */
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
    private LocalDateTime nextRunAt;
    private LocalDateTime lastRunAt;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Integer deleted;
}
