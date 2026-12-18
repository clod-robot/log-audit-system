package com.audit.utils;

import org.springframework.beans.BeansException;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ApplicationContextAware;
import org.springframework.stereotype.Component;

/**
 * 进程角色守卫（供定时任务方法级隔离使用）
 *
 * <p>拆出独立采集进程后，主进程专属的定时任务（归档、心跳清理、基线训练等）
 * 不能因类级 @ConditionalOnProperty 被移除——否则依赖这些 Service 的 Controller
 * 会因 bean 缺失而启动失败。因此改为在 {@code @Scheduled} 方法内部按角色守卫。</p>
 */
@Component
public class RoleGuard implements ApplicationContextAware {

    private static volatile ApplicationContext ctx;

    public static final String ROLE_WEB = "web";
    public static final String ROLE_COLLECTOR = "collector";

    @Override
    public void setApplicationContext(ApplicationContext applicationContext) throws BeansException {
        ctx = applicationContext;
    }

    /** 当前进程是否为 web（主）角色；未配置时默认 web，保持原行为 */
    public static boolean isWeb() {
        return !ROLE_COLLECTOR.equals(role());
    }

    /** 当前进程是否为 collector（采集）角色 */
    public static boolean isCollector() {
        return ROLE_COLLECTOR.equals(role());
    }

    private static String role() {
        if (ctx == null) return ROLE_WEB;
        try {
            String r = ctx.getEnvironment().getProperty("audit.role", ROLE_WEB);
            return r == null || r.isBlank() ? ROLE_WEB : r.trim();
        } catch (Exception e) {
            return ROLE_WEB;
        }
    }
}
