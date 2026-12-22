package com.audit.soar;

import com.audit.entity.ResponseAction;
import com.audit.entity.SoarPlaybook;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** R4 剧本 DAG 解析与保存期校验 */
class PlaybookValidatorTest {

    private final Map<Long, ResponseAction> actions = new HashMap<>();
    private final Map<String, SoarPlaybook> playbooks = new HashMap<>();

    PlaybookValidatorTest() {
        actions.put(1L, action(1L, "封禁IP动作", "BLOCK_IP", "HIGH", 1));
        actions.put(2L, action(2L, "通知动作", "NOTIFY", "LOW", 1));
        actions.put(3L, action(3L, "停用动作", "WEBHOOK", "LOW", 0));
        SoarPlaybook child = new SoarPlaybook();
        child.setId(100L);
        child.setPlaybookCode("child-pb");
        child.setEnabled(1);
        playbooks.put("child-pb", child);
        SoarPlaybook disabled = new SoarPlaybook();
        disabled.setId(101L);
        disabled.setPlaybookCode("disabled-pb");
        disabled.setEnabled(0);
        playbooks.put("disabled-pb", disabled);
    }

    private static ResponseAction action(Long id, String name, String type, String risk, int enabled) {
        ResponseAction a = new ResponseAction();
        a.setId(id);
        a.setActionName(name);
        a.setActionType(type);
        a.setRiskLevel(risk);
        a.setEnabled(enabled);
        a.setUrl("https://fw.example.com/api");
        return a;
    }

    private static PlaybookGraph parse(String json) {
        return PlaybookGraph.parse(json);
    }

    private void validate(String json) {
        PlaybookValidator.validate(parse(json), 1L, actions::get, playbooks::get);
    }

    private String assertInvalid(String json, String expectFragment) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> validate(json));
        assertTrue(e.getMessage().contains(expectFragment), "期望包含 [" + expectFragment + "]，实际: " + e.getMessage());
        return e.getMessage();
    }

    @Test
    void acceptsAlertConditionBlockNotifyGraph() {
        String json = """
                {"start":"check","nodes":[
                  {"key":"check","type":"CONDITION","name":"是否高危","config":{"branches":[
                     {"expr":"threatLevel >= 4 && sourceIp != ''","next":"block"}]},"next":"notify"},
                  {"key":"block","type":"ACTION","name":"封禁源IP","config":{"actionId":1,"params":{"op":"block"}},
                   "next":"notify","nextOnFailure":"note","retry":{"max":2,"intervalSeconds":1},"timeoutSeconds":10,
                   "compensate":{"actionId":1,"params":{"op":"unblock"}}},
                  {"key":"note","type":"ACTION","name":"失败备注","config":{"actionType":"NOTIFY","params":{"recipient":"soc"}}},
                  {"key":"notify","type":"ACTION","name":"通知","config":{"actionId":2}}
                ]}
                """;
        PlaybookGraph g = parse(json);
        assertEquals("check", g.start);
        assertEquals(4, g.nodes.size());
        assertEquals(2, g.node("block").retryMax);
        assertTrue(g.node("block").hasCompensate());
        assertDoesNotThrow(() -> validate(json));
    }

    @Test
    void parseRejectsMalformedStructures() {
        assertThrows(IllegalArgumentException.class, () -> parse(null));
        assertThrows(IllegalArgumentException.class, () -> parse("  "));
        assertThrows(IllegalArgumentException.class, () -> parse("not json"));
        assertThrows(IllegalArgumentException.class, () -> parse("[]"));
        assertThrows(IllegalArgumentException.class, () -> parse("{\"start\":\"a\",\"nodes\":[]}"));
        assertThrows(IllegalArgumentException.class, () -> parse("{\"start\":\"a\",\"nodes\":[{\"type\":\"ACTION\"}]}"));
        assertThrows(IllegalArgumentException.class, () -> parse("{\"start\":\"a\",\"nodes\":[{\"key\":\"1bad\",\"type\":\"ACTION\"}]}"));
        assertThrows(IllegalArgumentException.class, () -> parse("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"LOOP\"}]}"));
        assertThrows(IllegalArgumentException.class, () -> parse(
                "{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"ACTION\"},{\"key\":\"a\",\"type\":\"ACTION\"}]}"));
        assertThrows(IllegalArgumentException.class, () -> parse(
                "{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"ACTION\",\"config\":\"x\"}]}"));
        assertThrows(IllegalArgumentException.class, () -> parse(
                "{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"ACTION\",\"retry\":5}]}"));
    }

    @Test
    void startAndReferencesMustExist() {
        assertInvalid("{\"start\":\"nope\",\"nodes\":[{\"key\":\"a\",\"type\":\"WAIT\",\"config\":{\"seconds\":1}}]}", "起始节点不存在");
        assertInvalid("{\"nodes\":[{\"key\":\"a\",\"type\":\"WAIT\",\"config\":{\"seconds\":1}}]}", "start");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"WAIT\",\"config\":{\"seconds\":1},\"next\":\"ghost\"}]}", "不存在的节点");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"WAIT\",\"config\":{\"seconds\":1},\"next\":\"a\"}]}", "不能指向自身");
    }

    @Test
    void cycleIsRejected() {
        assertInvalid("""
                {"start":"a","nodes":[
                  {"key":"a","type":"CONDITION","config":{"branches":[{"expr":"threatLevel > 1","next":"b"}]}},
                  {"key":"b","type":"CONDITION","config":{"branches":[{"expr":"threatLevel > 2","next":"a"}]}}
                ]}
                """, "环路");
    }

    @Test
    void conditionNodeValidation() {
        assertInvalid("""
                {"start":"c","nodes":[{"key":"c","type":"CONDITION","config":{"branches":[{"expr":"","next":"c2"}]}},
                 {"key":"c2","type":"ACTION","config":{"actionId":2}}]}
                """, "缺少 expr");
        assertInvalid("""
                {"start":"c","nodes":[{"key":"c","type":"CONDITION","config":{"branches":[{"expr":"threatLevel >","next":"c2"}]}},
                 {"key":"c2","type":"ACTION","config":{"actionId":2}}]}
                """, "表达式非法");
        assertInvalid("""
                {"start":"c","nodes":[{"key":"c","type":"CONDITION","config":{"branches":[{"expr":"threatLevel > 1","next":"ghost"}]}}]}
                """, "不存在的节点");
        assertInvalid("""
                {"start":"c","nodes":[{"key":"c","type":"CONDITION","config":{"branches":[{"expr":"threatLevel > 1"}]}}]}
                """, "缺少 next");
    }

    @Test
    void actionNodeValidation() {
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"ACTION\",\"config\":{\"actionId\":999}}]}", "动作不存在");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"ACTION\",\"config\":{\"actionId\":3}}]}", "已停用");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"ACTION\",\"config\":{}}]}", "actionType");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"ACTION\",\"config\":{\"actionType\":\"SHELL\"}}]}", "actionType");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"ACTION\",\"config\":{\"actionId\":2},\"retry\":{\"max\":9}}]}", "retry.max");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"ACTION\",\"config\":{\"actionId\":2},\"retry\":{\"max\":1,\"intervalSeconds\":999}}]}", "intervalSeconds");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"ACTION\",\"config\":{\"actionId\":2},\"timeoutSeconds\":0}]}", "timeoutSeconds");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"ACTION\",\"config\":{\"actionId\":2},\"compensate\":{\"actionId\":999}}]}", "补偿动作");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"ACTION\",\"config\":{\"actionType\":\"WEBHOOK\",\"url\":\"ftp://x\"}}]}", "url");
    }

    @Test
    void approvalAndWaitValidation() {
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"APPROVAL\",\"timeoutSeconds\":0}]}", "审批超时");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"APPROVAL\",\"retry\":{\"max\":1}}]}", "不支持重试");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"WAIT\",\"config\":{\"seconds\":0}}]}", "seconds");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"WAIT\",\"config\":{\"seconds\":3601}}]}", "seconds");
        assertInvalid("{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"WAIT\"}]}", "seconds");
        assertDoesNotThrow(() -> validate(
                "{\"start\":\"a\",\"nodes\":[{\"key\":\"a\",\"type\":\"WAIT\",\"config\":{\"seconds\":10},\"next\":\"b\"},"
                        + "{\"key\":\"b\",\"type\":\"APPROVAL\",\"name\":\"人工确认\",\"timeoutSeconds\":600}]}"));
    }

    @Test
    void subPlaybookValidation() {
        assertInvalid("{\"start\":\"s\",\"nodes\":[{\"key\":\"s\",\"type\":\"SUBPLAYBOOK\",\"config\":{}}]}", "playbookCode");
        assertInvalid("{\"start\":\"s\",\"nodes\":[{\"key\":\"s\",\"type\":\"SUBPLAYBOOK\",\"config\":{\"playbookCode\":\"ghost\"}}]}", "不存在");
        assertInvalid("{\"start\":\"s\",\"nodes\":[{\"key\":\"s\",\"type\":\"SUBPLAYBOOK\",\"config\":{\"playbookCode\":\"disabled-pb\"}}]}", "未启用");
        assertDoesNotThrow(() -> validate(
                "{\"start\":\"s\",\"nodes\":[{\"key\":\"s\",\"type\":\"SUBPLAYBOOK\",\"config\":{\"playbookCode\":\"child-pb\"}}]}"));
        // 自引用
        PlaybookGraph self = PlaybookGraph.parse(
                "{\"start\":\"s\",\"nodes\":[{\"key\":\"s\",\"type\":\"SUBPLAYBOOK\",\"config\":{\"playbookCode\":\"self-pb\"}}]}");
        SoarPlaybook me = new SoarPlaybook();
        me.setId(1L);
        me.setPlaybookCode("self-pb");
        me.setEnabled(1);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () ->
                PlaybookValidator.validate(self, 1L, actions::get, c -> "self-pb".equals(c) ? me : null));
        assertTrue(e.getMessage().contains("自身"), e.getMessage());

        // 间接循环 A→B→A：保存 A 时沿 B 的已保存引用回溯到 A，应被拒绝
        String graphA = "{\"start\":\"s\",\"nodes\":[{\"key\":\"s\",\"type\":\"SUBPLAYBOOK\",\"config\":{\"playbookCode\":\"cyc-b\"}}]}";
        String graphB = "{\"start\":\"s\",\"nodes\":[{\"key\":\"s\",\"type\":\"SUBPLAYBOOK\",\"config\":{\"playbookCode\":\"cyc-a\"}}]}";
        SoarPlaybook pbA = new SoarPlaybook();
        pbA.setId(1L);
        pbA.setPlaybookCode("cyc-a");
        pbA.setEnabled(1);
        pbA.setGraphJson(graphA);
        SoarPlaybook pbB = new SoarPlaybook();
        pbB.setId(2L);
        pbB.setPlaybookCode("cyc-b");
        pbB.setEnabled(1);
        pbB.setGraphJson(graphB);
        Map<String, SoarPlaybook> cycle = new HashMap<>();
        cycle.put("cyc-a", pbA);
        cycle.put("cyc-b", pbB);
        IllegalArgumentException cyc = assertThrows(IllegalArgumentException.class, () ->
                PlaybookValidator.validate(PlaybookGraph.parse(graphA), 1L, actions::get, cycle::get));
        assertTrue(cyc.getMessage().contains("循环"), cyc.getMessage());
    }

    @Test
    void parallelBranchesValidAndRestricted() {
        String valid = """
                {"start":"p","nodes":[
                  {"key":"p","type":"PARALLEL","name":"并行通知","config":{"branches":["n1","n2"]},"next":"join"},
                  {"key":"n1","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"join"},
                  {"key":"n2","type":"CONDITION","config":{"branches":[{"expr":"threatLevel >= 3","next":"n2a"}]},"next":"join"},
                  {"key":"n2a","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"join"},
                  {"key":"join","type":"ACTION","config":{"actionType":"NOTIFY"}}
                ]}
                """;
        assertDoesNotThrow(() -> validate(valid));

        assertInvalid("""
                {"start":"p","nodes":[{"key":"p","type":"PARALLEL","config":{"branches":["n1"]}},
                 {"key":"n1","type":"ACTION","config":{"actionType":"NOTIFY"}}]}
                """, "至少需要 2 个分支");
        assertInvalid("""
                {"start":"p","nodes":[{"key":"p","type":"PARALLEL","config":{"branches":["n1","ghost"]}},
                 {"key":"n1","type":"ACTION","config":{"actionType":"NOTIFY"}}]}
                """, "不存在");
        // 分支共享节点
        assertInvalid("""
                {"start":"p","nodes":[
                  {"key":"p","type":"PARALLEL","config":{"branches":["a","b"]},"next":"join"},
                  {"key":"a","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"shared"},
                  {"key":"b","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"shared"},
                  {"key":"shared","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"join"},
                  {"key":"join","type":"ACTION","config":{"actionType":"NOTIFY"}}
                ]}
                """, "共享");
        // 分支内高危动作
        assertInvalid("""
                {"start":"p","nodes":[
                  {"key":"p","type":"PARALLEL","config":{"branches":["a","b"]},"next":"join"},
                  {"key":"a","type":"ACTION","config":{"actionId":1},"next":"join"},
                  {"key":"b","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"join"},
                  {"key":"join","type":"ACTION","config":{"actionType":"NOTIFY"}}
                ]}
                """, "高危动作");
        // 分支内不允许审批/等待/子流程
        assertInvalid("""
                {"start":"p","nodes":[
                  {"key":"p","type":"PARALLEL","config":{"branches":["a","b"]},"next":"join"},
                  {"key":"a","type":"APPROVAL","next":"join"},
                  {"key":"b","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"join"},
                  {"key":"join","type":"ACTION","config":{"actionType":"NOTIFY"}}
                ]}
                """, "仅支持 ACTION/CONDITION");
        // 失败分支指向 join 不允许
        assertInvalid("""
                {"start":"p","nodes":[
                  {"key":"p","type":"PARALLEL","config":{"branches":["a","b"]},"next":"join"},
                  {"key":"a","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"join","nextOnFailure":"join"},
                  {"key":"b","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"join"},
                  {"key":"join","type":"ACTION","config":{"actionType":"NOTIFY"}}
                ]}
                """, "失败分支");
    }
}
