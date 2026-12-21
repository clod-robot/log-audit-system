package com.audit.soar.action;

/** 动作目录适配器 SPI：实现类注册为 Spring Bean 即自动进入动作目录 */
public interface SoarActionAdapter {

    /** 动作类型编码：WEBHOOK / BLOCK_IP / DISABLE_ACCOUNT / ISOLATE_HOST / NOTIFY / CREATE_TICKET */
    String type();

    /** 执行动作；演练模式下只记录请求不发起外部调用/内部写入（由实现自行保证） */
    ActionResult execute(ActionDef def, ActionContext ctx);
}
