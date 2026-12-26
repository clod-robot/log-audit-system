import axios from 'axios'
import qs from 'qs'
import { ElMessage } from 'element-plus'

let redirecting = false

/** 默认请求超时（毫秒）；长任务接口可在 api/index.js 中通过 timeout 覆盖 */
export const DEFAULT_TIMEOUT = 15000

/**
 * 统一 API 错误（UX-02）：业务失败与 HTTP 失败均 reject ApiError，保留 response / code / data，
 * 消费方可优先读取 e.message / e.code / e.data，同时兼容旧的 e?.response?.data?.message。
 */
export class ApiError extends Error {
  constructor(message, options = {}) {
    super(message || '请求失败')
    this.name = 'ApiError'
    const response = options.response || null
    const body = response?.data
    const bodyObj = body && typeof body === 'object' && !(body instanceof Blob) ? body : null
    this.response = response
    this.status = options.status ?? response?.status ?? null
    this.code = options.code !== undefined ? options.code : (bodyObj?.code ?? this.status)
    if (options.data !== undefined) {
      this.data = options.data
    } else if (bodyObj && bodyObj.data !== undefined) {
      this.data = bodyObj.data
    } else {
      this.data = bodyObj ?? null
    }
  }
}

export function isApiError(e) {
  return e instanceof ApiError
}

// 安全修复：Mock 开关由构建环境变量控制，生产构建默认为 false。
// 开发环境未设置时保持 true 以便无后端预览；执行 `VITE_USE_MOCK=false npm run build` 即关闭。
export const USE_MOCK = import.meta.env.VITE_USE_MOCK !== undefined
  ? import.meta.env.VITE_USE_MOCK === 'true'
  : import.meta.env.DEV === true

const TOKEN_KEY = 'audit_token'

export function getToken() {
  const token = localStorage.getItem(TOKEN_KEY)
  // 兼容历史版本误存的字符串 "undefined"/"null"
  return token && token !== 'undefined' && token !== 'null' ? token : null
}
export function setToken(token) {
  localStorage.setItem(TOKEN_KEY, token)
}
export function removeToken() {
  localStorage.removeItem(TOKEN_KEY)
}

const request = axios.create({
  baseURL: '/api',
  timeout: DEFAULT_TIMEOUT,
  withCredentials: false, // 安全修复：Bearer Token 模式不携带 Cookie，避免 CSRF
  paramsSerializer: (params) => qs.stringify(params, { indices: false })
})

request.interceptors.request.use(config => {
  const token = getToken()
  if (token) config.headers.Authorization = `Bearer ${token}`
  // 支持 per-request timeout 覆盖：未显式指定时回落到默认 15s
  if (config.timeout === undefined || config.timeout === null) config.timeout = DEFAULT_TIMEOUT
  return config
})

request.interceptors.response.use(
  response => {
    const res = response.data
    if (res && res.code !== undefined && res.code !== 200) {
      const message = res.message || '请求失败'
      ElMessage.error(message)
      return Promise.reject(new ApiError(message, { code: res.code, data: res.data, response }))
    }
    return res
  },
  error => {
    if (error instanceof ApiError) return Promise.reject(error)
    const status = error.response?.status
    const body = error.response?.data
    const bodyObj = body && typeof body === 'object' && !(body instanceof Blob) ? body : null
    const isTimeout = error.code === 'ECONNABORTED' || /timeout/i.test(error.message || '')
    let message = bodyObj?.message || error.message || '网络异常'
    if (isTimeout) message = '请求超时，请稍后重试'

    if (status === 401) {
      message = '登录已过期，请重新登录'
      // 并发请求同时返回 401 时只弹一次、只跳一次，避免登录页被反复刷新
      if (!redirecting) {
        redirecting = true
        removeToken()
        ElMessage.error(message)
        const onLogin = location.pathname === '/login'
        if (!onLogin) {
          const redirect = encodeURIComponent(location.pathname + location.search)
          location.replace(`/login?redirect=${redirect}`)
        } else {
          redirecting = false
        }
      }
    } else if (status === 403) {
      message = '没有权限执行此操作'
      ElMessage.error(message)
    } else if (!(body instanceof Blob)) {
      // 二进制下载（如 PDF 导出）的错误由调用方解析，避免重复提示
      message = bodyObj?.message || (isTimeout ? '请求超时，请稍后重试' : '网络异常')
      ElMessage.error(message)
    }

    return Promise.reject(new ApiError(message, {
      code: bodyObj?.code ?? status ?? error.code ?? null,
      data: bodyObj && bodyObj.data !== undefined ? bodyObj.data : (bodyObj ?? null),
      response: error.response,
      status
    }))
  }
)

export default request
