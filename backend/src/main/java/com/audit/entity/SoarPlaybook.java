package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/** SOAR 剧本定义：DAG 存 graph_json（nodes + start），触发条件与演练模式随剧本配置 */
@Data
public class SoarPlaybook implements Serializable {

    private Long id;

    /** 剧本编码（唯一，字母数字下划线中划线，1-64） */
    private String playbookCode;

    private String name;

    private String description;

    /** DAG 定义 JSON：{"start":"key","nodes":[{key,type,name,config,next,...}]} */
    private String graphJson;

    /** 自动触发最低威胁等级 1-5（空=不自动触发） */
    private Integer triggerMinLevel;

    /** 自动触发事件类型，逗号分隔，空=全部 */
    private String triggerAlertType;

    /** 告警命中后是否自动执行 1/0 */
    private Integer autoExecute;

    /** 演练模式 1=只记录不执行 0=真实执行 */
    private Integer dryRun;

    private Integer enabled;

    /** 执行级超时秒（0=不限） */
    private Integer timeoutSeconds;

    private Integer version;

    private String createdBy;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Long deleted;
}
