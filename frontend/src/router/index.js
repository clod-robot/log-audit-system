import { createRouter, createWebHistory } from 'vue-router'
import Layout from '@/views/Layout.vue'
import { getToken } from '@/api/request'
import { loadPermissions, routeAllowed } from '@/utils/permission'

/**
 * 路由权限矩阵（三权分立前端适配）
 * meta.perm   —— 权限点，与后端 PERMISSION_CATALOG 对齐；未标注则所有登录用户可见
 * meta.roles  —— 主角色白名单（用于后端仅授权特定角色的页面，如响应联动仅 ADMIN）
 * 菜单裁剪与路由守卫共用 utils/permission.js 的 routeAllowed() 判定
 */
const routes = [
  {
    path: '/login',
    name: 'Login',
    component: () => import('@/views/Login.vue'),
    meta: { title: '登录' }
  },
  {
    path: '/',
    component: Layout,
    redirect: '/dashboard',
    children: [
      { path: 'dashboard', name: 'Dashboard', component: () => import('@/views/Dashboard.vue'), meta: { title: '安全态势大屏', icon: 'DataBoard' } },
      { path: 'logs', name: 'LogSearch', component: () => import('@/views/LogSearch.vue'), meta: { title: '日志检索', icon: 'Search', perm: 'log:view' } },
      { path: 'saved-searches', name: 'SavedSearch', component: () => import('@/views/SavedSearch.vue'), meta: { title: '保存的检索', icon: 'Collection', roles: ['ADMIN', 'SEC_ADMIN', 'AUDITOR', 'AUDIT_ADMIN'] } },
      { path: 'saved-searches', name: 'SavedSearch', component: () => import('@/views/SavedSearch.vue'), meta: { title: '保存的检索', icon: 'Collection', roles: ['ADMIN', 'SEC_ADMIN', 'AUDITOR', 'AUDIT_ADMIN'] } },
      { path: 'alerts', name: 'AlertCenter', component: () => import('@/views/AlertCenter.vue'), meta: { title: '告警中心', icon: 'Bell', perm: 'alert:view' } },
      { path: 'incidents', name: 'IncidentCenter', component: () => import('@/views/IncidentCenter.vue'), meta: { title: '事件中心', icon: 'Tickets', perm: 'alert:view' } },
      { path: 'notifications', name: 'NotificationCenter', component: () => import('@/views/NotificationCenter.vue'), meta: { title: '通知中心', icon: 'Message', perm: 'system:manage' } },
      { path: 'forensic', name: 'ForensicSearch', component: () => import('@/views/ForensicSearch.vue'), meta: { title: '事件溯源', icon: 'ZoomIn', perm: 'log:view' } },
      { path: 'response', name: 'ResponseAutomation', component: () => import('@/views/ResponseAutomation.vue'), meta: { title: '响应联动', icon: 'Lightning', roles: ['ADMIN'] } },
      { path: 'soar', name: 'SoarAutomation', component: () => import('@/views/SoarAutomation.vue'), meta: { title: '自动化响应', icon: 'Operation', roles: ['ADMIN', 'SEC_ADMIN', 'AUDITOR', 'AUDIT_ADMIN'] } },
      { path: 'correlation', name: 'CorrelationAnalysis', component: () => import('@/views/CorrelationAnalysis.vue'), meta: { title: '关联分析', icon: 'Share', perm: 'log:view' } },
      { path: 'scenarios', name: 'ScenarioCenter', component: () => import('@/views/ScenarioCenter.vue'), meta: { title: '安全场景', icon: 'Odometer', perm: 'rule:view' } },
      { path: 'behavior', name: 'BehaviorAnalysis', component: () => import('@/views/BehaviorAnalysis.vue'), meta: { title: '行为分析', icon: 'TrendCharts', perm: 'rule:view' } },
      { path: 'rules', name: 'RuleManage', component: () => import('@/views/RuleManage.vue'), meta: { title: '关联规则', icon: 'SetUp', perm: 'rule:edit' } },
      { path: 'assets', name: 'AssetManage', component: () => import('@/views/AssetManage.vue'), meta: { title: '资产管理', icon: 'Monitor', perm: 'asset:view' } },
      { path: 'protocols', name: 'ProtocolSettings', component: () => import('@/views/ProtocolSettings.vue'), meta: { title: '接入协议', icon: 'Link', perm: 'system:manage' } },
      { path: 'collector', name: 'CollectorManage', component: () => import('@/views/CollectorManage.vue'), meta: { title: '采集管理', icon: 'Connection', perm: 'system:manage' } },
      { path: 'storage', name: 'StorageLifecycle', component: () => import('@/views/StorageLifecycle.vue'), meta: { title: '存储生命周期', icon: 'Files', perm: 'system:manage' } },
      { path: 'search-engine', name: 'SearchEngine', component: () => import('@/views/SearchEngine.vue'), meta: { title: '检索引擎', icon: 'Cpu', perm: 'system:manage' } },
      { path: 'threat-intel', name: 'ThreatIntel', component: () => import('@/views/ThreatIntel.vue'), meta: { title: '威胁情报', icon: 'Aim', perm: 'system:manage' } },
      { path: 'compliance', name: 'ComplianceCenter', component: () => import('@/views/ComplianceCenter.vue'), meta: { title: '合规管理', icon: 'CircleCheck', perm: 'compliance:view' } },
      { path: 'reports', name: 'ReportCenter', component: () => import('@/views/ReportCenter.vue'), meta: { title: '报表中心', icon: 'Document', perm: 'report:view' } },
      { path: 'custom-reports', name: 'CustomReportDesigner', component: () => import('@/views/CustomReportDesigner.vue'), meta: { title: '自定义报表', icon: 'EditPen', perm: 'report:view' } },
      { path: 'gov', name: 'AuditSupervision', component: () => import('@/views/AuditSupervision.vue'), meta: { title: '审计监督', icon: 'View', perm: 'audit:manage' } },
      { path: 'access', name: 'AccessControl', component: () => import('@/views/AccessControl.vue'), meta: { title: '分级分权', icon: 'Lock', perm: 'access:manage' } },
      { path: 'cluster', name: 'ClusterNodes', component: () => import('@/views/ClusterNodes.vue'), meta: { title: '分布式节点', icon: 'Platform', perm: 'cluster:manage' } },
      { path: 'mfa-settings', name: 'MfaSettings', component: () => import('@/views/MfaSettings.vue'), meta: { title: '双因素认证', icon: 'Key' } },
      { path: 'settings', name: 'Settings', component: () => import('@/views/Settings.vue'), meta: { title: '系统设置', icon: 'Setting', perm: 'system:settings' } }
    ]
  }
]

const router = createRouter({
  history: createWebHistory(),
  routes
})

router.beforeEach(async (to, from, next) => {
  document.title = to.meta.title ? to.meta.title + ' - 日志审计平台' : '日志审计平台'
  // 安全修复：受保护路由必须已登录，未认证跳转登录页
  const requiresAuth = to.matched.some(r => r.path === '/' || r.meta?.requiresAuth)
  if (requiresAuth && !getToken()) {
    next({ path: '/login', query: { redirect: to.fullPath } })
    return
  }
  if (to.path === '/login' && getToken()) {
    next('/dashboard')
    return
  }
  // 三权分立：按权限点/角色拦截越权页面访问（后端仍逐接口强制校验，此处是体验层防护）
  if (requiresAuth && getToken()) {
    await loadPermissions()
    if (!routeAllowed(to)) {
      next('/dashboard')
      return
    }
  }
  next()
})

export default router
