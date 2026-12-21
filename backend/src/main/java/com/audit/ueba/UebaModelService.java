package com.audit.ueba;

import com.audit.common.PageResult;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.AuditLog;
import com.audit.entity.BehaviorAnomaly;
import com.audit.entity.UebaModel;
import com.audit.entity.UebaModelState;
import com.audit.mapper.BehaviorAnomalyMapper;
import com.audit.mapper.UebaModelMapper;
import com.audit.mapper.UebaModelStateMapper;
import com.audit.ueba.model.BehaviorModel;
import com.audit.ueba.model.BehaviorSignal;
import com.audit.utils.RoleGuard;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * UEBA 行为模型编排服务（R3）：
 * <ul>
 *   <li>模型注册：Spring 注入全部 {@link BehaviorModel} SPI 实现，按编码排序</li>
 *   <li>训练调度：定时（每小时，仅 web 进程）/ 手动触发；参数落库 ueba_model；每次训练版本 +1</li>
 *   <li>冷启动：模型自身 ready=false 或样本量 &lt; coldStartMinSamples → COLD_START，不产出信号</li>
 *   <li>实时检测：日志入库后异步评估启用且 READY 的模型，命中信号以 Redis 按天去重后写入 behavior_anomaly</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class UebaModelService {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
    };
    private static final int STATE_BATCH = 500;
    private static final long CACHE_TTL_MS = 30_000L;

    private final List<BehaviorModel> modelList;
    private final UebaModelMapper modelMapper;
    private final UebaModelStateMapper stateMapper;
    private final BehaviorAnomalyMapper anomalyMapper;
    private final RedisTemplate<String, Object> redisTemplate;
    private final ThreadPoolManager poolManager;
    private final UebaProperties props;

    /** code -> 模型实现（按 code 排序，保证训练/检测顺序稳定） */
    private final Map<String, BehaviorModel> beans = new LinkedHashMap<>();
    private volatile Map<String, UebaModel> activeCache = Map.of();
    private volatile long cacheAt = 0L;

    @PostConstruct
    void init() {
        List<BehaviorModel> sorted = new ArrayList<>(modelList == null ? List.of() : modelList);
        sorted.sort(Comparator.comparing(BehaviorModel::code));
        for (BehaviorModel m : sorted) {
            beans.put(m.code(), m);
        }
    }

    public List<String> modelCodes() {
        return new ArrayList<>(beans.keySet());
    }

    /** 定时训练（仅 web 进程） */
    @Scheduled(cron = "${audit.ueba.train-cron:0 20 2 * * ?}")
    public void scheduledTrain() {
        if (!props.isEnabled() || !props.isTrainEnabled() || !RoleGuard.isWeb()) return;
        try {
            List<Map<String, Object>> r = trainAll("SCHEDULER");
            log.info("UEBA 模型定时训练完成: {}", r);
        } catch (Exception e) {
            log.warn("UEBA 模型定时训练异常: {}", e.getMessage());
        }
    }

    /**
     * 全量训练所有已注册模型。
     *
     * @param operator 触发人（用户名 / SCHEDULER）
     * @return 每个模型的训练结果
     */
    public List<Map<String, Object>> trainAll(String operator) {
        LocalDateTime now = LocalDateTime.now().withNano(0);
        int days = Math.max(1, props.getTrainLookbackDays());
        LocalDateTime from = now.minusDays(days);
        int minSamples = Math.max(1, props.getColdStartMinSamples());
        List<Map<String, Object>> results = new ArrayList<>();

        for (BehaviorModel m : beans.values()) {
            long t0 = System.nanoTime();
            UebaModel row = ensureModelRow(m);
            Map<String, Object> params = mergeParams(m, row.getParamsJson());
            String status;
            long samples = 0;
            int stateCount = 0;
            String remark;
            Integer nextVersion = row.getVersion();
            try {
                stateMapper.deleteByModel(m.code());
                BehaviorModel.TrainResult tr = m.train(from, now, params);
                List<UebaModelState> states = tr == null || tr.states() == null ? List.of() : tr.states();
                for (int i = 0; i < states.size(); i += STATE_BATCH) {
                    stateMapper.batchUpsert(states.subList(i, Math.min(states.size(), i + STATE_BATCH)));
                }
                samples = tr == null ? 0 : tr.sampleCount();
                stateCount = states.size();
                boolean ownReady = tr != null && tr.ready();
                if (ownReady && samples >= minSamples && stateCount > 0) {
                    status = "READY";
                    remark = tr.remark();
                } else {
                    status = "COLD_START";
                    if (!ownReady) {
                        remark = tr == null ? "未返回训练结果" : tr.remark();
                    } else if (stateCount == 0) {
                        remark = "冷启动：未产出模型状态";
                    } else {
                        remark = "冷启动：样本量 " + samples + " < 阈值 " + minSamples;
                    }
                }
                nextVersion = (row.getVersion() == null ? 0 : row.getVersion()) + 1;
            } catch (Exception e) {
                status = "FAILED";
                remark = "训练异常: " + e.getMessage();
                samples = 0;
                stateCount = 0;
                log.warn("UEBA 模型 {} 训练失败: {}", m.code(), e.getMessage());
            }

            UebaModel upd = new UebaModel();
            upd.setId(row.getId());
            upd.setModelName(m.name());
            upd.setModelType(m.type());
            upd.setStatus(status);
            upd.setParamsJson(writeJson(params));
            upd.setSampleCount(samples);
            upd.setStateCount(stateCount);
            if (nextVersion != null) upd.setVersion(nextVersion);
            upd.setTrainWindowStart(from);
            upd.setTrainWindowEnd(now);
            upd.setTrainedAt(now);
            upd.setTrainedBy(truncate(operator == null ? "unknown" : operator, 64));
            upd.setRemark(truncate(remark == null ? "" : remark, 255));
            modelMapper.updateById(upd);

            Map<String, Object> r = new LinkedHashMap<>();
            r.put("modelCode", m.code());
            r.put("modelName", m.name());
            r.put("status", status);
            r.put("sampleCount", samples);
            r.put("stateCount", stateCount);
            r.put("version", nextVersion);
            r.put("durationMs", (System.nanoTime() - t0) / 1_000_000);
            r.put("remark", remark);
            results.add(r);
        }
        refreshModelsCache();
        return results;
    }

    /** 模型元数据列表（首次访问自动初始化默认行） */
    public List<UebaModel> listModels() {
        for (BehaviorModel m : beans.values()) {
            ensureModelRow(m);
        }
        List<UebaModel> rows = modelMapper.selectAllOrdered();
        return rows == null ? List.of() : rows;
    }

    /** 启用/停用模型；返回更新后的模型，不存在返回 null */
    public UebaModel toggle(String modelCode, boolean enabled) {
        String code = modelCode == null ? "" : modelCode.trim().toUpperCase();
        if (!beans.containsKey(code)) throw new IllegalArgumentException("未知模型: " + modelCode);
        UebaModel row = modelMapper.selectByCode(code);
        if (row == null) row = ensureModelRow(beans.get(code));
        if (row == null) return null;
        UebaModel upd = new UebaModel();
        upd.setId(row.getId());
        upd.setEnabled(enabled ? 1 : 0);
        modelMapper.updateById(upd);
        row.setEnabled(enabled ? 1 : 0);
        refreshModelsCache();
        return row;
    }

    /** 模型状态分页（审计/巡检） */
    public PageResult<UebaModelState> states(String modelCode, String keyword, long page, long size) {
        String code = modelCode == null ? "" : modelCode.trim().toUpperCase();
        if (!beans.containsKey(code)) throw new IllegalArgumentException("未知模型: " + modelCode);
        String kw = keyword == null || keyword.isBlank() ? null : truncate(keyword.trim(), 64);
        long p = Math.max(1, page);
        long s = Math.max(1, Math.min(size, 200));
        List<UebaModelState> list = stateMapper.selectPageStates(code, kw, (p - 1) * s, s);
        if (list == null) list = List.of();
        long total = stateMapper.countStates(code, kw);
        return PageResult.of(list, total, p, s);
    }

    /** 刷新 READY 且启用模型缓存 */
    public void refreshModelsCache() {
        try {
            List<UebaModel> rows = modelMapper.selectAllOrdered();
            Map<String, UebaModel> map = new LinkedHashMap<>();
            if (rows != null) {
                for (UebaModel r : rows) {
                    if (r != null && r.getEnabled() != null && r.getEnabled() == 1
                            && "READY".equals(r.getStatus()) && beans.containsKey(r.getModelCode())) {
                        map.put(r.getModelCode(), r);
                    }
                }
            }
            activeCache = map;
        } catch (Exception e) {
            log.debug("刷新 UEBA 模型缓存失败: {}", e.getMessage());
            activeCache = Map.of();
        }
        cacheAt = System.currentTimeMillis();
    }

    private Map<String, UebaModel> activeModels() {
        long now = System.currentTimeMillis();
        if (cacheAt == 0L || now - cacheAt > CACHE_TTL_MS) {
            refreshModelsCache();
        }
        return activeCache;
    }

    // ==================== 实时检测 ====================

    /** 日志入库后异步检测（不阻塞入库主流程；队列饱和时丢弃） */
    public void detectAsync(AuditLog logEntity) {
        if (!props.isEnabled() || logEntity == null) return;
        try {
            poolManager.getAlertPool().submit(() -> {
                try {
                    detect(logEntity);
                } catch (Exception e) {
                    log.debug("UEBA 实时检测异常: {}", e.getMessage());
                }
            });
        } catch (Exception ignored) {
            // 检测是尽力而为的能力
        }
    }

    /** 同步检测（供异步任务与测试调用） */
    public void detect(AuditLog logEntity) {
        if (!props.isEnabled() || logEntity == null) return;
        Map<String, UebaModel> active = activeModels();
        if (active.isEmpty()) return;
        for (UebaModel row : active.values()) {
            BehaviorModel m = beans.get(row.getModelCode());
            if (m == null) continue;
            try {
                Map<String, Object> params = mergeParams(m, row.getParamsJson());
                List<BehaviorSignal> sigs = m.detect(logEntity, params);
                if (sigs == null) continue;
                for (BehaviorSignal sig : sigs) {
                    if (sig != null) persistSignal(sig, logEntity);
                }
            } catch (Exception e) {
                log.debug("UEBA 模型 {} 检测异常: {}", row.getModelCode(), e.getMessage());
            }
        }
    }

    /** 信号落库（Redis 按 模型+主体+异常类型+日期 去重，6 小时 TTL） */
    boolean persistSignal(BehaviorSignal sig, AuditLog logEntity) {
        if (sig == null) return false;
        LocalDateTime time = logEntity.getLogTime() == null ? LocalDateTime.now() : logEntity.getLogTime();
        String dedupKey = "behavior:anomaly:" + sig.dimension() + ":" + sig.subjectType() + ":"
                + sig.subjectKey() + ":" + sig.anomalyType() + ":" + time.toLocalDate();
        try {
            Boolean first = redisTemplate.opsForValue().setIfAbsent(dedupKey, "1", 6, TimeUnit.HOURS);
            if (!Boolean.TRUE.equals(first)) return false;
        } catch (Exception e) {
            log.debug("UEBA 信号去重异常: {}", e.getMessage());
            return false;
        }
        try {
            BehaviorAnomaly a = new BehaviorAnomaly();
            a.setSubjectType(truncate(sig.subjectType(), 16));
            a.setSubjectKey(truncate(sig.subjectKey(), 128));
            a.setDimension(truncate(sig.dimension(), 32));
            a.setAnomalyType(truncate(sig.anomalyType(), 64));
            a.setDeviationScore(Math.max(1, Math.min(100, sig.deviationScore())));
            a.setActualValue(truncate(sig.actualValue(), 200));
            a.setExpectedValue(truncate(sig.expectedValue(), 200));
            a.setDetailJson(writeJson(sig.detail()));
            a.setStatus(0);
            a.setEventTime(time);
            a.setDeleted(0);
            anomalyMapper.insert(a);
            return true;
        } catch (Exception e) {
            log.debug("UEBA 信号落库失败: {}", e.getMessage());
            return false;
        }
    }

    // ==================== 模型元数据 / 参数 ====================

    private UebaModel ensureModelRow(BehaviorModel m) {
        UebaModel row = modelMapper.selectByCode(m.code());
        if (row != null) return row;
        UebaModel n = new UebaModel();
        n.setModelCode(m.code());
        n.setModelName(m.name());
        n.setModelType(m.type());
        n.setEnabled(1);
        n.setStatus("UNTRAINED");
        n.setParamsJson(writeJson(m.defaultParams()));
        n.setSampleCount(0L);
        n.setStateCount(0);
        n.setVersion(0);
        n.setDeleted(0L);
        modelMapper.insert(n);
        return n;
    }

    private Map<String, Object> mergeParams(BehaviorModel m, String paramsJson) {
        Map<String, Object> merged = new LinkedHashMap<>(m.defaultParams());
        if (paramsJson != null && !paramsJson.isBlank()) {
            try {
                Map<String, Object> stored = JSON.readValue(paramsJson, MAP_TYPE);
                if (stored != null) merged.putAll(stored);
            } catch (Exception e) {
                log.debug("解析模型 {} 参数失败，使用默认值: {}", m.code(), e.getMessage());
            }
        }
        return merged;
    }

    private static String writeJson(Object o) {
        try {
            return JSON.writeValueAsString(o);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }
}
