// ============================================================
// SSE (Server-Sent Events) 客户端封装
// 替代轮询，实现服务端主动推送；支持断线自动重连、心跳检测
// ============================================================
import { USE_MOCK, getToken } from '@/api/request'
import { sseApi } from '@/api'

/**
 * 建立 SSE 连接。
 * EventSource 不能设置请求头：先携带 Bearer Token 换取 60 秒一次性票据，
 * 再用 ?ticket= 建连，避免 JWT 出现在 URL / 代理访问日志中。
 * @param {string} url 事件流地址
 * @param {object} handlers 事件处理器 { dashboard, alert, connected, onStatus }
 * @returns {object} 控制器 { close }
 */
export function connectSSE(url, handlers) {
  // Mock 模式：用定时器模拟服务端推送
  if (USE_MOCK) {
    return mockSSE(handlers)
  }

  let source = null
  let retryTimer = null
  let retryCount = 0
  let closed = false
  const MAX_RETRY = 10

  // 安全修复：SSE 数据可能畸形，统一安全解析，避免单点异常中断事件处理
  function safeParse(data) {
    try { return JSON.parse(data) } catch (e) { return null }
  }

  function scheduleRetry() {
    if (closed) return
    if (retryCount >= MAX_RETRY) {
      handlers.onStatus?.({ connected: false, retrying: false, exhausted: true })
      return
    }
    retryCount++
    // 指数退避重连：1s, 2s, 4s ... 最大 30s；每次重连都会重新申请票据
    const delay = Math.min(1000 * Math.pow(2, retryCount - 1), 30000)
    retryTimer = setTimeout(connect, delay)
  }

  async function connect() {
    if (closed) return
    handlers.onStatus?.({ connected: false, retrying: retryCount > 0 })
    // 未登录/令牌已清理：停止重连，由路由守卫引导登录
    if (!getToken()) {
      handlers.onStatus?.({ connected: false, unauthorized: true })
      return
    }

    let ticket = null
    try {
      const res = await sseApi.ticket()
      ticket = res?.data?.ticket || null
    } catch (e) {
      if (!closed) scheduleRetry()
      return
    }
    if (closed) return
    if (!ticket) {
      scheduleRetry()
      return
    }

    const sep = url.includes('?') ? '&' : '?'
    source = new EventSource(`${url}${sep}ticket=${encodeURIComponent(ticket)}`)

    source.addEventListener('connected', (e) => {
      retryCount = 0
      handlers.onStatus?.({ connected: true, retrying: false })
      const d = safeParse(e.data); if (d) handlers.connected?.(d)
    })

    source.addEventListener('dashboard', (e) => {
      const d = safeParse(e.data); if (d) handlers.dashboard?.(d)
    })

    source.addEventListener('alert', (e) => {
      const d = safeParse(e.data); if (d) handlers.alert?.(d)
    })

    source.onerror = () => {
      // 票据已消费，EventSource 自动重连会一直 401，必须主动关闭后换新票据
      if (source) { source.close(); source = null }
      if (closed) return
      handlers.onStatus?.({ connected: false, retrying: true })
      if (!getToken()) {
        handlers.onStatus?.({ connected: false, unauthorized: true })
        return
      }
      scheduleRetry()
    }
  }

  connect()
  return {
    close() {
      closed = true
      if (source) source.close()
      if (retryTimer) clearTimeout(retryTimer)
    }
  }
}

/** Mock 模式：模拟 SSE 推送（每 3 秒推送一次，与后端 @Scheduled 一致） */
function mockSSE(handlers) {
  import('@/mock/data').then(({ logTrend, threatLevelDistribution, attackDistribution, geoDistribution, allAlerts, overview }) => {
    handlers.onStatus?.({ connected: true, retrying: false, mock: true })
    handlers.connected?.({ clientId: 'mock-client', time: Date.now() })
  })

  const timer = setInterval(async () => {
    const { logTrend, attackDistribution, geoDistribution, overview, allAlerts } = await import('@/mock/data')
    const t = logTrend(24)
    handlers.dashboard?.({
      timestamp: Date.now(),
      overview: {
        ...overview,
        todayLogs: overview.todayLogs + Math.floor(Math.random() * 100),
        pendingAlerts: Math.max(0, overview.pendingAlerts + Math.floor(Math.random() * 5) - 2)
      },
      trend: { times: t.times, logValues: t.logValues, alertValues: t.alertValues },
      distribution: attackDistribution,
      attackTypes: attackDistribution,
      geo: geoDistribution,
      runtime: {
        metrics: { 'logs.received': t.logValues.reduce((a, b) => a + b, 0), 'alerts.raised': 3847 },
        pools: { parse: { active: 2, queue: 12 }, write: 'virtual-thread' }
      }
    })
    // 偶发推送新告警
    if (Math.random() > 0.7) {
      const { allAlerts } = await import('@/mock/data')
      handlers.alert?.(allAlerts[Math.floor(Math.random() * allAlerts.length)])
    }
  }, 3000)

  return { close() { clearInterval(timer) } }
}
