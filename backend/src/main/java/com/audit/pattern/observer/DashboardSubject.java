package com.audit.pattern.observer;

import java.util.Map;

/**
 * 【观察者模式】大屏数据主题接口
 * 数据更新时通知所有订阅者（SSE 客户端）。
 */
public interface DashboardSubject {
    void attach(DashboardObserver observer);
    void detach(DashboardObserver observer);
    void notifyObservers(Map<String, Object> data);

    /** 观察者接口 */
    interface DashboardObserver {
        String id();
        void update(Map<String, Object> data);
        boolean isAlive();
    }
}
