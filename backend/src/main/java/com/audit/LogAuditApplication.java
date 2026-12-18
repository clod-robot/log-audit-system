package com.audit;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * 日志审计系统启动类
 */
@EnableScheduling
@SpringBootApplication
public class LogAuditApplication {
    public static void main(String[] args) {
        SpringApplication.run(LogAuditApplication.class, args);
    }
}
