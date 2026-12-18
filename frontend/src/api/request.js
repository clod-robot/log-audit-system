import axios from 'axios'
import qs from 'qs'
import { ElMessage } from 'element-plus'

let redirecting = false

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
  timeout: 15000,
  withCredentials: false, // 安全修复：Bearer Token 模式不携带 Cookie，避免 CSRF
  paramsSerializer: (params) => qs.stringify(params, { indices: false })
})

request.interceptors.request.use(config => {
  const token = getToken()
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

request.interceptors.response.use(
  response => {
    const res = response.data
    if (res && res.code !== undefined && res.code !== 200) {
      ElMessage.error(res.message || '请求失败')
      return Promise.reject(new Error(res.message))
    }
    return res
  },
  error => {
    const status = error.response?.status
    if (status === 401) {
      // 并发请求同时返回 401 时只弹一次、只跳一次，避免登录页被反复刷新
      if (!redirecting) {
        redirecting = true
        removeToken()
        ElMessage.error('登录已过期，请重新登录')
        const onLogin = location.pathname === '/login'
        if (!onLogin) {
          const redirect = encodeURIComponent(location.pathname + location.search)
          location.replace(`/login?redirect=${redirect}`)
        } else {
          redirecting = false
        }
      }
    } else if (status === 403) {
      ElMessage.error('没有权限执行此操作')
    } else if (!(error.response?.data instanceof Blob)) {
      // 二进制下载（如 PDF 导出）的错误由调用方解析，避免重复提示
      ElMessage.error(error.response?.data?.message || '网络异常')
    }
    return Promise.reject(error)
  }
)

export default request
