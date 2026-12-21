package com.audit.ueba;

import com.audit.ueba.RiskScoringService.Factor;
import com.audit.ueba.RiskScoringService.Signal;
import com.audit.ueba.RiskScoringService.Score;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** R3 风险评分：时间衰减、各级权重、因子汇总、上限截断、传播因子 */
class RiskScoringServiceTest {

    private final RiskScoringService svc = new RiskScoringService();
    private final LocalDateTime now = LocalDateTime.of(2026, 12, 21, 12, 0, 0);

    @Test
    void decayUsesHalfLife() {
        assertEquals(1.0, svc.decay(now, now, 24), 1e-9);
        assertEquals(0.5, svc.decay(now.minusHours(24), now, 24), 1e-6);
        assertEquals(0.25, svc.decay(now.minusHours(48), now, 24), 1e-6);
        assertEquals(Math.pow(0.5, 0.5), svc.decay(now.minusHours(12), now, 24), 1e-6);
        // 未来时间按 1 计（时钟漂移不放大权重）
        assertEquals(1.0, svc.decay(now.plusHours(3), now, 24), 1e-9);
        // 非法半衰期不衰减
        assertEquals(1.0, svc.decay(now.minusHours(48), now, 0), 1e-9);
        assertEquals(1.0, svc.decay(null, now, 24), 1e-9);
    }

    @Test
    void rawWeightsByFactorType() {
        assertEquals(2, svc.alertWeight(1), 1e-9);
        assertEquals(6, svc.alertWeight(2), 1e-9);
        assertEquals(10, svc.alertWeight(3), 1e-9);
        assertEquals(16, svc.alertWeight(4), 1e-9);
        assertEquals(24, svc.alertWeight(5), 1e-9);
        assertEquals(2, svc.alertWeight(null), 1e-9, "未知/空级别按 1 级");
        assertEquals(24, svc.alertWeight(99), 1e-9, "越界级别收敛到 5 级");

        assertEquals(15, svc.iocRaw(null), 1e-9);
        assertEquals(15, svc.iocRaw(0), 1e-9);
        assertEquals(35, svc.iocRaw(80), 1e-9);
        assertEquals(40, svc.iocRaw(100), 1e-9);
        assertEquals(40, svc.iocRaw(500), 1e-9, "IOC 单条上限 40");

        assertEquals(24, svc.behaviorRaw(80), 1e-9);
        assertEquals(30, svc.behaviorRaw(100), 1e-9);
        assertEquals(0, svc.behaviorRaw(null), 1e-9);

        assertEquals(8, svc.responseRaw(1), 1e-9);
        assertEquals(4, svc.responseRaw(0), 1e-9);
        assertEquals(4, svc.responseRaw(null), 1e-9);
    }

    @Test
    void riskLevelBoundaries() {
        assertEquals("CRITICAL", RiskScoringService.riskLevel(80));
        assertEquals("HIGH", RiskScoringService.riskLevel(79));
        assertEquals("HIGH", RiskScoringService.riskLevel(60));
        assertEquals("MEDIUM", RiskScoringService.riskLevel(59));
        assertEquals("MEDIUM", RiskScoringService.riskLevel(40));
        assertEquals("LOW", RiskScoringService.riskLevel(39));
        assertEquals("LOW", RiskScoringService.riskLevel(20));
        assertEquals("INFO", RiskScoringService.riskLevel(19));
        assertEquals("INFO", RiskScoringService.riskLevel(1));
        assertEquals("NONE", RiskScoringService.riskLevel(0));
    }

    @Test
    void scoreEntityAggregatesDecayedFactors() {
        List<Signal> sigs = List.of(
                // 24 分，当前（不衰减）
                new Signal("USER", "alice", RiskScoringService.TYPE_ALERT, 24, now, "5级"),
                // 10 分，24 小时前 -> 5
                new Signal("USER", "alice", RiskScoringService.TYPE_ALERT, 10, now.minusHours(24), "3级"),
                // 35 分，48 小时前 -> 8.75
                new Signal("USER", "alice", RiskScoringService.TYPE_IOC, 35, now.minusHours(48), "ip 6.6.6.6"),
                // 24 分，当前
                new Signal("USER", "alice", RiskScoringService.TYPE_BEHAVIOR, 24, now, "首次登录主机[FIRST_SEEN]"),
                // 8 分，当前
                new Signal("USER", "alice", RiskScoringService.TYPE_RESPONSE, 8, now, "block_ip"));

        Score sc = svc.scoreEntity(sigs, now, 24);
        assertEquals(29.0, sc.getAlertScore(), 1e-9);
        assertEquals(8.75, sc.getIocScore(), 1e-9);
        assertEquals(24.0, sc.getBehaviorScore(), 1e-9);
        assertEquals(8.0, sc.getResponseScore(), 1e-9);
        assertEquals(0.0, sc.getPropagationScore(), 1e-9);
        assertEquals(69.75, sc.getTotal(), 1e-9);
        assertEquals(2, sc.getAlertCount());
        assertEquals(1, sc.getIocCount());
        assertEquals(1, sc.getBehaviorCount());
        assertEquals(1, sc.getResponseCount());
        assertEquals(now, sc.getMaxSignalTime());
        assertEquals(4, sc.getFactors().size());

        Factor alert = sc.getFactors().get(0);
        assertEquals("ALERT", alert.getType());
        assertEquals("告警", alert.getLabel());
        assertEquals(34.0, alert.getRawScore(), 1e-9);
        assertEquals(29.0, alert.getScore(), 1e-9);
        assertEquals(2, alert.getCount());
        assertEquals("5级×1、3级×1", alert.getDetail());
    }

    @Test
    void scoreIsCappedAt100() {
        List<Signal> sigs = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            sigs.add(new Signal("HOST", "srv-1", RiskScoringService.TYPE_ALERT, 24, now, "5级"));
        }
        Score sc = svc.scoreEntity(sigs, now, 24);
        assertEquals(192.0, sc.getAlertScore(), 1e-9);
        assertEquals(100.0, sc.getTotal(), 1e-9);
        assertEquals("CRITICAL", RiskScoringService.riskLevel((int) Math.round(sc.getTotal())));
    }

    @Test
    void emptyOrNullSignalsGiveZero() {
        assertEquals(0.0, svc.scoreEntity(null, now, 24).getTotal(), 1e-9);
        Score sc = svc.scoreEntity(List.of(), now, 24);
        assertEquals(0.0, sc.getTotal(), 1e-9);
        assertTrue(sc.getFactors().isEmpty());
        assertNull(sc.getMaxSignalTime());
    }

    @Test
    void propagationFactorAddsAndRecomputesTotal() {
        Score sc = svc.scoreEntity(List.of(
                new Signal("HOST", "web-01", RiskScoringService.TYPE_ALERT, 24, now, "5级")), now, 24);
        assertEquals(24.0, sc.getTotal(), 1e-9);

        svc.addPropagation(sc, 36.0, 36.0, List.of("USER:alice 得分72.0×0.5=36.0"));
        assertEquals(36.0, sc.getPropagationScore(), 1e-9);
        assertEquals(1, sc.getPropagationCount());
        assertEquals(60.0, sc.getTotal(), 1e-9);
        assertEquals(2, sc.getFactors().size());
        Factor p = sc.getFactors().get(1);
        assertEquals("PROPAGATION", p.getType());
        assertEquals("风险传播", p.getLabel());
        assertEquals(36.0, p.getRawScore(), 1e-9);
        assertEquals(36.0, p.getScore(), 1e-9);
        assertEquals(1, p.getCount());
        assertTrue(p.getDetail().contains("USER:alice"));

        // 截断（raw 48 -> capped 40）后按截断分计入综合分
        Score sc2 = svc.scoreEntity(List.of(
                new Signal("HOST", "h", RiskScoringService.TYPE_ALERT, 24, now, "5级")), now, 24);
        svc.addPropagation(sc2, 48.0, 40.0, List.of("USER:u 得分48.0×1.0=48.0"));
        assertEquals(40.0, sc2.getPropagationScore(), 1e-9);
        assertEquals(64.0, sc2.getTotal(), 1e-9);
        assertEquals(48.0, sc2.getFactors().get(1).getRawScore(), 1e-9);

        // 0 / null 不追加
        svc.addPropagation(sc2, 0, 0, List.of());
        assertEquals(2, sc2.getFactors().size());
        svc.addPropagation(null, 10, 10, List.of());
    }
}
