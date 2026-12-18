package com.audit.entity;

import lombok.Data;
import java.io.Serializable;

@Data
public class SysUserRole implements Serializable {
    private Long id;
    private Long userId;
    private String roleCode;
}