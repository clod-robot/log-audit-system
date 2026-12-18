package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** 合规标准（等保2.0 / 网络安全法 / SOX / ISO27001） */
@Data
public class ComplianceStandard implements Serializable {
    private Long id;
    private String standardCode;
    private String standardName;
    private String shortName;
    private String version;
    private String description;
    private Integer enabled;
    private Integer builtin;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Long deleted;
}