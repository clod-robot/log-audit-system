package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** 资产生命周期与自动发现留痕 */
@Data
public class AssetLifecycleLog implements Serializable {
    private Long id;
    private Long assetId;
    private String assetName;
    /** DISCOVER/ONLINE/CHANGE/RETIRE/PROBE */
    private String action;
    private String fromStatus;
    private String toStatus;
    private String operator;
    private String detail;
    private LocalDateTime createTime;
}