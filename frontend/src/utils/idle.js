/**
 * 空闲会话看门狗：默认 30 分钟无任何用户操作即触发回调（前端体验层）。
 * 超时时长可由后端下发（登录响应 / auth info 的 idleTimeoutMs）配置，
 * 并缓存在 localStorage 的 audit_idle_timeout_ms 键，缺省回退 30 分钟。
 * 服务端同时按 Redis 活跃时间强制校验，绕过前端直接调接口也会 401。
 */
export const DEFAULT_IDLE_MS = 30 * 60 * 1000
export const IDLE_TIMEOUT_STORAGE_KEY = 'audit_idle_timeout_ms'
const MIN_IDLE_MS = 1000
const EVENTS = ['mousemove', 'keydown', 'click', 'scroll', 'wheel', 'touchstart']

let timer = null
let timeoutMs = DEFAULT_IDLE_MS
let callback = null

function normalizeMs(ms) {
  const n = Number(ms)
  return Number.isFinite(n) && n >= MIN_IDLE_MS ? Math.floor(n) : 0
}

/** 配置空闲超时时长（毫秒）；可选持久化到 localStorage 供后续会话读取 */
export function configureIdleTimeout(ms, { persist = false } = {}) {
  const valid = normalizeMs(ms)
  if (valid > 0) {
    timeoutMs = valid
    if (persist && typeof localStorage !== 'undefined') {
      try { localStorage.setItem(IDLE_TIMEOUT_STORAGE_KEY, String(valid)) } catch (e) { /* ignore */ }
    }
  }
  return timeoutMs
}

export function getIdleTimeout() {
  return timeoutMs
}

/** 读取 localStorage 中缓存的空闲超时时长（毫秒），无有效值时返回 0 */
export function readStoredIdleTimeout() {
  if (typeof localStorage === 'undefined') return 0
  try {
    return normalizeMs(localStorage.getItem(IDLE_TIMEOUT_STORAGE_KEY))
  } catch (e) {
    return 0
  }
}

function arm() {
  if (timer) clearTimeout(timer)
  timer = setTimeout(async () => {
    timer = null
    const cb = callback
    stopIdleWatch()
    if (cb) await cb()
  }, timeoutMs)
}

function onActivity() {
  // 节流：1 秒内的连续事件只重置一次定时器，避免高频 mousemove 造成开销
  if (timer) clearTimeout(timer)
  arm()
}

let lastArm = 0
function onActivityThrottled() {
  const now = Date.now()
  if (now - lastArm < 1000) return
  lastArm = now
  onActivity()
}

/**
 * 启动看门狗。
 * @param {Function} cb 超时回调
 * @param {number} [ms] 可选显式超时时长；未传或非法时沿用 configureIdleTimeout 配置（默认 30 分钟）
 */
export function startIdleWatch(cb, ms) {
  stopIdleWatch()
  callback = cb
  const explicit = normalizeMs(ms)
  if (explicit > 0) timeoutMs = explicit
  EVENTS.forEach(e => window.addEventListener(e, onActivityThrottled, { passive: true, capture: true }))
  arm()
}

export function stopIdleWatch() {
  if (timer) { clearTimeout(timer); timer = null }
  EVENTS.forEach(e => window.removeEventListener(e, onActivityThrottled, { capture: true }))
  callback = null
}
