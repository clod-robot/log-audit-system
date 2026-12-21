package com.audit.soar.action;

import com.fasterxml.jackson.databind.ObjectMapper;

/** 动作层轻量 JSON 序列化工具 */
final class PlaybookGraphJson {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private PlaybookGraphJson() {
    }

    static String write(Object o) throws Exception {
        return MAPPER.writeValueAsString(o);
    }
}
