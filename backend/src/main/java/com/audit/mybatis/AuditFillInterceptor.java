package com.audit.mybatis;

import org.apache.ibatis.executor.Executor;
import org.apache.ibatis.mapping.MappedStatement;
import org.apache.ibatis.mapping.SqlCommandType;
import org.apache.ibatis.plugin.Interceptor;
import org.apache.ibatis.plugin.Intercepts;
import org.apache.ibatis.plugin.Invocation;
import org.apache.ibatis.plugin.Signature;

import java.lang.reflect.Field;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 实体公共字段填充插件（自研，替代 MyBatis-Plus 的 MetaObjectHandler）。
 *
 * <p>在 SQL 执行前补齐实体上的通用字段，避免每个业务方法重复赋值：
 * <ul>
 *   <li>INSERT：主键 id（雪花）、createTime、updateTime、逻辑删除标记 deleted=0</li>
 *   <li>UPDATE：updateTime</li>
 * </ul>
 * 仅对普通实体生效；参数为 Map/集合（批量场景）时不介入，由业务显式赋值。
 */
@Intercepts({
        @Signature(type = Executor.class, method = "update", args = {MappedStatement.class, Object.class})
})
public class AuditFillInterceptor implements Interceptor {

    /**
     * 类 -> (字段名 -> 字段) 的字段索引缓存。
     * 原实现缓存 Field[] 后每次按名称线性扫描并重复 setAccessible，一次 INSERT 要扫 4 遍；
     * 改为构建期一次索引 + 一次 setAccessible，热路径变为 O(1) 查表。
     */
    private static final Map<Class<?>, Map<String, Field>> FIELD_CACHE = new ConcurrentHashMap<>();

    @Override
    public Object intercept(Invocation invocation) throws Throwable {
        Object[] args = invocation.getArgs();
        MappedStatement ms = (MappedStatement) args[0];
        Object parameter = args[1];
        // 仅处理业务实体；参数为 Long/String/Map 等简单类型时跳过，
        // 否则 JDK21 下对 java.lang.Long.value 做 setAccessible 会抛 InaccessibleObjectException
        if (parameter != null && !(parameter instanceof Map) && isEntity(parameter.getClass())) {
            SqlCommandType type = ms.getSqlCommandType();
            if (type == SqlCommandType.INSERT) {
                fillInsert(parameter);
            } else if (type == SqlCommandType.UPDATE) {
                fillUpdate(parameter);
            }
        }
        return invocation.proceed();
    }

    private void fillInsert(Object entity) {
        LocalDateTime now = LocalDateTime.now();
        Field idField = field(entity, "id");
        if (idField != null && idField.getType() == Long.class) {
            Object id = get(entity, idField);
            if (id == null) {
                set(entity, idField, IdGen.nextId());
            }
        }
        Field createTime = field(entity, "createTime");
        if (createTime != null && createTime.getType() == LocalDateTime.class && get(entity, createTime) == null) {
            set(entity, createTime, now);
        }
        Field updateTime = field(entity, "updateTime");
        if (updateTime != null && updateTime.getType() == LocalDateTime.class && get(entity, updateTime) == null) {
            set(entity, updateTime, now);
        }
        Field deleted = field(entity, "deleted");
        if (deleted != null && get(entity, deleted) == null) {
            // 标志软删表 Integer=0；删除令牌表 BIGINT 用 0L（存活行恒为 0，被删行为主键 id）
            if (deleted.getType() == Integer.class) {
                set(entity, deleted, 0);
            } else if (deleted.getType() == Long.class) {
                set(entity, deleted, 0L);
            }
        }
    }

    private void fillUpdate(Object entity) {
        Field updateTime = field(entity, "updateTime");
        if (updateTime != null && updateTime.getType() == LocalDateTime.class) {
            set(entity, updateTime, LocalDateTime.now());
        }
    }

    private static boolean isEntity(Class<?> clazz) {
        return clazz.getName().startsWith("com.audit.");
    }

    private static Field field(Object entity, String name) {
        Map<String, Field> index = FIELD_CACHE.computeIfAbsent(entity.getClass(), c -> {
            Field[] fields = c.getDeclaredFields();
            Map<String, Field> map = new ConcurrentHashMap<>(fields.length * 2);
            for (Field f : fields) {
                f.setAccessible(true);
                map.putIfAbsent(f.getName(), f);
            }
            return map;
        });
        return index.get(name);
    }

    private static Object get(Object target, Field field) {
        try {
            return field.get(target);
        } catch (IllegalAccessException e) {
            return null;
        }
    }

    private static void set(Object target, Field field, Object value) {
        try {
            field.set(target, value);
        } catch (IllegalAccessException ignored) {
            // 字段不可写时跳过，由调用方负责赋值
        }
    }
}
