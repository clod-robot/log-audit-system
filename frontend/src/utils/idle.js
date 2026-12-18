/**
 * 空闲会话看门狗：30 分钟无任何用户操作即触发回调（前端体验层）。
 * 服务端同时按 Redis 活跃时间强制校验，绕过前端直接调接口也会 401。
 */
const IDLE_MS = 30 * 60 * 1000
const EVENTS = ['mousemove', 'keydown', 'click', 'scroll', 'wheel', 'touchstart']

let timer = null
let timeoutMs = IDLE_MS
let callback = null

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

export function startIdleWatch(cb, ms = IDLE_MS) {
  stopIdleWatch()
  callback = cb
  timeoutMs = ms
  EVENTS.forEach(e => window.addEventListener(e, onActivityThrottled, { passive: true, capture: true }))
  arm()
}

export function stopIdleWatch() {
  if (timer) { clearTimeout(timer); timer = null }
  EVENTS.forEach(e => window.removeEventListener(e, onActivityThrottled, { capture: true }))
  callback = null
}
