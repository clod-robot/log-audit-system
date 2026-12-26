import { reactive } from 'vue'
import { getToken } from '@/api/request'
import { authApi } from '@/api'

/**
 * 全局权限中心（三权分立前端适配）
 * - perms: 服务端返回的权限点集合（唯一权威来源，后端逐接口强制校验，前端仅做菜单裁剪与路由拦截）
 * - role:  当前主角色编码（ADMIN / SYS_ADMIN / SEC_ADMIN / AUDIT_ADMIN / AUDITOR / OPERATOR / VIEWER ...）
 * - 路由 meta.perm 命中 perms 或 perms 含 '*' 即可见；meta.roles 命中当前角色即可见
 */
export const permStore = reactive({
  perms: [],
  role: '',
  username: '',
  dataScope: '',
  idleTimeoutMs: 0,
  loaded: false,
  loading: null
})

export function hasPerm(p) {
  if (!p) return true
  return permStore.perms.includes('*') || permStore.perms.includes(p)
}

export function hasAnyRole(roles) {
  if (!roles || !roles.length) return true
  return roles.includes(permStore.role)
}

/** 路由是否对当前用户可见（菜单裁剪与守卫共用同一判定） */
export function routeAllowed(route) {
  const meta = route.meta || {}
  return hasPerm(meta.perm) && hasAnyRole(meta.roles)
}

/** 登录后加载权限档案；并发调用共享同一次请求 */
export async function loadPermissions(force = false) {
  if (!getToken()) return permStore
  if (permStore.loaded && !force) return permStore
  if (!permStore.loading) {
    permStore.loading = authApi.info()
      .then(res => {
        const d = res?.data || {}
        permStore.perms = Array.isArray(d.permissions) ? d.permissions : []
        permStore.role = d.role || ''
        permStore.username = d.username || ''
        permStore.dataScope = d.dataScope || ''
        const idle = Number(d.idleTimeoutMs)
        if (Number.isFinite(idle) && idle > 0) permStore.idleTimeoutMs = idle
        permStore.loaded = true
      })
      .catch(() => { /* 401 由拦截器统一处理；失败时按无权限处理，菜单裁剪到公共页 */ })
      .finally(() => { permStore.loading = null })
  }
  await permStore.loading
  return permStore
}

export function resetPermissions() {
  permStore.perms = []
  permStore.role = ''
  permStore.username = ''
  permStore.dataScope = ''
  permStore.idleTimeoutMs = 0
  permStore.loaded = false
}
