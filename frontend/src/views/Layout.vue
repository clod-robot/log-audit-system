<template>
  <el-container class="layout-wrapper">
    <!-- 桌面侧边栏（≥992px） -->
    <el-aside v-if="!isMobile" :width="isCollapse ? '64px' : '220px'" class="layout-aside">
      <div class="logo" @click="goPage('/dashboard')">
        <el-icon :size="26" color="#409eff"><DataBoard /></el-icon>
        <span v-if="!isCollapse" class="logo-text">日志审计平台</span>
      </div>
      <AppMenu :plain="plainMenus" :groups="manageGroups" :collapse="isCollapse" />
      <div class="aside-footer" v-if="!isCollapse">
        <div class="online-dot"></div>
        <span>采集引擎运行中</span>
      </div>
    </el-aside>

    <!-- 移动端抽屉（<992px） -->
    <el-drawer
      v-model="drawerVisible"
      direction="ltr"
      :with-header="false"
      size="240px"
      class="mobile-drawer"
      append-to-body
    >
      <div class="mobile-menu">
        <div class="logo" @click="goPage('/dashboard')">
          <el-icon :size="26" color="#409eff"><DataBoard /></el-icon>
          <span class="logo-text">日志审计平台</span>
        </div>
        <AppMenu :plain="plainMenus" :groups="manageGroups" @select="onMenuSelect" />
        <div class="aside-footer">
          <div class="online-dot"></div>
          <span>采集引擎运行中</span>
        </div>
      </div>
    </el-drawer>

    <el-container class="layout-content">
      <el-header class="layout-header">
        <div class="header-left">
          <el-icon class="collapse-btn" @click="toggleNav" :size="20">
            <component :is="isMobile ? 'Fold' : (isCollapse ? 'Expand' : 'Fold')" />
          </el-icon>
          <el-breadcrumb separator="/" class="header-crumb">
            <el-breadcrumb-item>首页</el-breadcrumb-item>
            <el-breadcrumb-item>{{ $route.meta.title }}</el-breadcrumb-item>
          </el-breadcrumb>
        </div>
        <div class="header-right">
          <el-badge :value="pendingAlerts" :max="99" class="bell-badge">
            <el-icon :size="20" @click="goPage('/alerts')" style="cursor:pointer"><Bell /></el-icon>
          </el-badge>
          <span class="header-time header-clock">{{ currentTime }}</span>
          <el-dropdown>
            <div class="user-info">
              <el-avatar :size="32" style="background:#409eff">{{ userName.slice(0, 1).toUpperCase() }}</el-avatar>
              <span class="user-name">{{ userName }}</span>
              <el-icon class="user-arrow"><ArrowDown /></el-icon>
            </div>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item @click="handleLogout">退出登录</el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </el-header>

      <el-main class="layout-main">
        <router-view />
      </el-main>
    </el-container>
  </el-container>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import router from '@/router'
import AppMenu from '@/components/AppMenu.vue'
import { removeToken } from '@/api/request'
import { authApi, dashboardApi } from '@/api'
import { loadPermissions, resetPermissions, routeAllowed, permStore } from '@/utils/permission'
import {
  startIdleWatch, stopIdleWatch, configureIdleTimeout, readStoredIdleTimeout, getIdleTimeout
} from '@/utils/idle'

async function handleLogout() {
  // 先通知服务端把当前令牌加入黑名单（退出即失效），失败也不阻塞本地清理
  try { await authApi.logout() } catch (e) { /* 令牌可能已过期，忽略 */ }
  removeToken()
  resetPermissions() // 防止切换账号后残留上一账号的角色/权限
  router.push('/login')
}

// ---------- 响应式：移动端抽屉 ----------
const MOBILE_BREAKPOINT = 992
const isMobile = ref(typeof window !== 'undefined' && window.innerWidth < MOBILE_BREAKPOINT)
const drawerVisible = ref(false)

function handleResize() {
  isMobile.value = window.innerWidth < MOBILE_BREAKPOINT
  if (!isMobile.value) drawerVisible.value = false
}
function toggleNav() {
  if (isMobile.value) drawerVisible.value = true
  else isCollapse.value = !isCollapse.value
}
function onMenuSelect() { if (isMobile.value) drawerVisible.value = false }
function goPage(path) {
  if (isMobile.value) drawerVisible.value = false
  router.push(path)
}

const isCollapse = ref(false)
const currentTime = ref('')
const pendingAlerts = ref(0)
const userName = ref('未登录')
let timer = null
let pollTimer = null

// ---------- 空闲看门狗（UX-03：超时时长可配置，默认 30 分钟） ----------
let idleStarted = false
let appliedIdleMs = 0

function onIdleTimeout() {
  // 服务端在空闲超时后的首个请求已吊销令牌，这里只做本地清理，避免重复弹出 401 提示
  removeToken()
  resetPermissions()
  router.push('/login?reason=timeout')
}

/** 后端通过 auth info 下发 idleTimeoutMs 时热更新看门狗 */
function syncIdleTimeoutFromBackend() {
  const backendIdle = Number(permStore.idleTimeoutMs || 0)
  if (backendIdle < 1000 || backendIdle === appliedIdleMs) return
  appliedIdleMs = configureIdleTimeout(backendIdle, { persist: true })
  if (idleStarted) startIdleWatch(onIdleTimeout)
}

async function loadHeaderInfo() {
  // 权限档案由共享 store 维护（守卫/菜单/页面共用），这里只在首次拉取
  await loadPermissions()
  userName.value = permStore.username || '未知用户'
  syncIdleTimeoutFromBackend()
  try {
    const res = await dashboardApi.overview()
    pendingAlerts.value = Number(res?.data?.pendingAlerts || 0)
  } catch (e) { /* ignore */ }
}

// 管理侧聚合：管理类页面收进「管理中心」主菜单，按三权分成三组；其余业务页保持一级
const MANAGE_GROUPS = [
  { title: '接入协议（系统管理员）', paths: ['protocols'] },
  { title: '系统运维（系统管理员）', paths: ['notifications', 'assets', 'collector', 'storage', 'cluster', 'settings'] },
  { title: '安全策略（安全管理员）', paths: ['scenarios', 'behavior', 'rules', 'compliance', 'access'] },
  { title: '审计监督（审计管理员）', paths: ['gov', 'reports', 'custom-reports'] }
]
const MANAGE_PATHS = new Set(MANAGE_GROUPS.flatMap(g => g.paths))

const visibleMenus = computed(() => {
  const root = router.options.routes.find(r => r.path === '/')
  const children = root ? root.children : []
  // 三权分立菜单裁剪：meta.perm 命中权限点集合、meta.roles 命中主角色，两者同时满足才显示
  return children.filter(r => routeAllowed(r))
})

const plainMenus = computed(() => visibleMenus.value.filter(r => !MANAGE_PATHS.has(r.path)))

const manageGroups = computed(() => MANAGE_GROUPS
  .map(g => ({ title: g.title, items: visibleMenus.value.filter(r => g.paths.includes(r.path)) }))
  .filter(g => g.items.length > 0))

function updateTime() {
  const d = new Date()
  const week = ['日','一','二','三','四','五','六'][d.getDay()]
  currentTime.value = `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')} 周${week} ${String(d.getHours()).padStart(2,'0')}:${String(d.getMinutes()).padStart(2,'0')}:${String(d.getSeconds()).padStart(2,'0')}`
}

onMounted(() => {
  updateTime()
  loadHeaderInfo()
  timer = setInterval(updateTime, 1000)
  pollTimer = setInterval(loadHeaderInfo, 30000)
  window.addEventListener('resize', handleResize)
  handleResize()
  // 空闲超时：优先读取登录响应缓存（localStorage），否则回退默认 30 分钟；
  // 若 /auth/info 下发 idleTimeoutMs，loadHeaderInfo 中会热更新
  const storedIdle = readStoredIdleTimeout()
  if (storedIdle) configureIdleTimeout(storedIdle)
  appliedIdleMs = getIdleTimeout()
  startIdleWatch(onIdleTimeout)
  idleStarted = true
})
onUnmounted(() => {
  clearInterval(timer)
  clearInterval(pollTimer)
  window.removeEventListener('resize', handleResize)
  stopIdleWatch()
})
</script>

<style scoped>
.layout-wrapper { height: 100vh; }
.layout-content { min-width: 0; }
.layout-aside {
  background: #0d1b3a;
  transition: width 0.3s;
  display: flex;
  flex-direction: column;
}
.logo {
  height: 60px;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 0 18px;
  color: #fff;
  cursor: pointer;
  border-bottom: 1px solid rgba(255,255,255,0.1);
  white-space: nowrap;
  overflow: hidden;
}
.logo-text { font-size: 17px; font-weight: 600; }
.layout-aside .el-menu { border-right: none; flex: 1; }
.aside-footer {
  padding: 16px;
  color: #7a90b8;
  font-size: 12px;
  display: flex;
  align-items: center;
  gap: 8px;
  border-top: 1px solid rgba(255,255,255,0.1);
}
.online-dot {
  width: 8px; height: 8px; border-radius: 50%;
  background: #67c23a; box-shadow: 0 0 6px #67c23a;
}
.layout-header {
  background: #fff;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 20px;
  height: 60px;
  box-shadow: 0 1px 4px rgba(0,0,0,0.08);
}
.header-left { display: flex; align-items: center; gap: 18px; min-width: 0; }
.collapse-btn { cursor: pointer; flex-shrink: 0; }
.header-right { display: flex; align-items: center; gap: 22px; flex-shrink: 0; }
.header-time { color: #606266; font-size: 13px; }
.user-info {
  display: flex; align-items: center; gap: 8px;
  cursor: pointer; font-size: 14px;
}
.bell-badge { display: flex; align-items: center; }
.layout-main {
  background: #f0f2f5;
  padding: 0;
  overflow-y: auto;
  min-width: 0;
}

/* ---------- 移动端抽屉 ---------- */
.mobile-drawer :deep(.el-drawer__body) { padding: 0; overflow: hidden; }
.mobile-menu { height: 100%; display: flex; flex-direction: column; background: #0d1b3a; }
.mobile-menu .el-menu { border-right: none; flex: 1; overflow-y: auto; }

@media (max-width: 1199px) {
  .header-right { gap: 14px; }
}
@media (max-width: 991px) {
  .header-clock { display: none; }
  .header-crumb { display: none; }
}
@media (max-width: 767px) {
  .layout-header { padding: 0 12px; }
  .header-right { gap: 12px; }
  .user-name { display: none; }
  .user-arrow { display: none; }
}
</style>
