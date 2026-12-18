<template>
  <div class="page-container">
    <el-row :gutter="16" class="stat-row">
      <el-col :xs="12" :sm="6">
        <div class="stat-card"><div class="stat-icon" style="background:linear-gradient(135deg,#1a56db,#409eff)"><el-icon :size="26"><View /></el-icon></div>
          <div class="stat-info"><div class="stat-value">{{ formatNum(supervision.last7d || 0) }}</div><div class="stat-label">近 7 天写操作</div></div></div>
      </el-col>
      <el-col :xs="12" :sm="6">
        <div class="stat-card"><div class="stat-icon" style="background:linear-gradient(135deg,#009688,#4caf50)"><el-icon :size="26"><Timer /></el-icon></div>
          <div class="stat-info"><div class="stat-value">{{ formatNum(supervision.last24h || 0) }}</div><div class="stat-label">近 24 小时写操作</div></div></div>
      </el-col>
      <el-col :xs="12" :sm="6">
        <div class="stat-card"><div class="stat-icon" style="background:linear-gradient(135deg,#ff7d00,#ffb74d)"><el-icon :size="26"><Warning /></el-icon></div>
          <div class="stat-info"><div class="stat-value">{{ formatNum(failedCount) }}</div><div class="stat-label">当前筛选失败操作</div></div></div>
      </el-col>
      <el-col :xs="12" :sm="6">
        <div class="stat-card"><div class="stat-icon" style="background:linear-gradient(135deg,#909399,#c0c4cc)"><el-icon :size="26"><Lock /></el-icon></div>
          <div class="stat-info"><div class="stat-value">{{ supervision.passwordPolicy?.minLength || '-' }}</div><div class="stat-label">密码最小长度（策略）</div></div></div>
      </el-col>
    </el-row>

    <div class="table-card">
      <div class="toolbar">
        <el-input v-model="query.username" placeholder="操作人" size="small" clearable style="width:140px" @keyup.enter="doSearch" />
        <el-select v-model="query.httpMethod" placeholder="HTTP方法" size="small" clearable style="width:110px">
          <el-option v-for="m in ['POST','PUT','DELETE']" :key="m" :label="m" :value="m" />
        </el-select>
        <el-select v-model="query.success" placeholder="结果" size="small" clearable style="width:100px">
          <el-option label="成功" :value="1" /><el-option label="失败" :value="0" />
        </el-select>
        <el-input v-model="query.keyword" placeholder="URI / 参数关键字" size="small" clearable style="width:200px" @keyup.enter="doSearch" />
        <el-button type="primary" icon="Search" size="small" @click="doSearch">查询</el-button>
        <el-button icon="Refresh" size="small" @click="loadAll">刷新</el-button>
        <el-tag type="info" size="small">操作日志只增不删 · 监督系统管理员与安全管理员的全部写操作</el-tag>
      </div>

      <el-table :data="records" border stripe size="small" style="width:100%" v-loading="loading">
        <el-table-column label="时间" width="165">
          <template #default="{ row }">{{ fmt(row.createTime) }}</template>
        </el-table-column>
        <el-table-column prop="username" label="操作人" width="120" />
        <el-table-column prop="role" label="角色" width="130">
          <template #default="{ row }"><el-tag size="small" effect="plain" :type="roleTag(row.role)">{{ roleText(row.role) }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="httpMethod" label="方法" width="80" align="center">
          <template #default="{ row }"><el-tag size="small" :type="row.httpMethod === 'DELETE' ? 'danger' : (row.httpMethod === 'PUT' ? 'warning' : 'primary')">{{ row.httpMethod }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="uri" label="请求路径" min-width="180" show-overflow-tooltip />
        <el-table-column prop="params" label="参数(脱敏)" min-width="200" show-overflow-tooltip />
        <el-table-column label="结果" width="110" align="center">
          <template #default="{ row }">
            <el-tag :type="row.success ? 'success' : 'danger'" size="small">{{ row.success ? '成功' : '失败' }}</el-tag>
            <span style="margin-left:4px;font-size:12px;color:#909399">{{ row.resultCode }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="clientIp" label="来源IP" width="130" />
        <el-table-column prop="costMs" label="耗时" width="80" align="center">
          <template #default="{ row }">{{ row.costMs != null ? row.costMs + 'ms' : '-' }}</template>
        </el-table-column>
      </el-table>

      <el-pagination
        v-model:current-page="query.page"
        v-model:page-size="query.size"
        :total="total"
        :page-sizes="[20, 50, 100]"
        layout="total, sizes, prev, pager, next"
        style="margin-top:12px;justify-content:flex-end"
        @current-change="loadLogs"
        @size-change="() => { query.page = 1; loadLogs() }"
      />
    </div>

    <div class="table-card">
      <div class="toolbar">
        <span style="font-weight:600">三权分立权限矩阵</span>
        <el-tag type="info" size="small">任何一权都不拥有完整管理面，互相制衡</el-tag>
      </div>
      <el-row :gutter="16" v-if="matrixLoaded">
        <el-col v-for="(v, k) in matrix" :key="k" :xs="24" :sm="12" :md="8">
          <div class="matrix-card">
            <div class="matrix-title"><el-tag size="small">{{ k }}</el-tag> {{ v.name }}</div>
            <div class="matrix-section">
              <div class="matrix-label can">可以</div>
              <ul><li v-for="i in v.can" :key="i">{{ i }}</li></ul>
            </div>
            <div class="matrix-section">
              <div class="matrix-label cannot">禁止</div>
              <ul><li v-for="i in v.cannot" :key="i">{{ i }}</li></ul>
            </div>
          </div>
        </el-col>
      </el-row>
    </div>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { govApi } from '@/api'

const supervision = ref({})
const records = ref([])
const total = ref(0)
const loading = ref(false)
const matrix = ref({})
const matrixLoaded = ref(false)
const query = reactive({ page: 1, size: 20, username: '', httpMethod: '', success: null, keyword: '' })

const failedCount = computed(() => records.value.filter(r => !r.success).length)

const ROLE_MAP = {
  ROLE_ADMIN: ['danger', '超级管理员'],
  ROLE_SYS_ADMIN: ['primary', '系统管理员'],
  ROLE_SEC_ADMIN: ['warning', '安全管理员'],
  ROLE_AUDIT_ADMIN: ['success', '审计管理员'],
  ADMIN: ['danger', '超级管理员'],
  SYS_ADMIN: ['primary', '系统管理员'],
  SEC_ADMIN: ['warning', '安全管理员'],
  AUDIT_ADMIN: ['success', '审计管理员']
}
function roleTag(r) { return (ROLE_MAP[r] || ['info'])[0] }
function roleText(r) { return (ROLE_MAP[r] || ['info'])[1] || r }

function fmt(t) {
  if (!t) return '-'
  return String(t).replace('T', ' ').slice(0, 19)
}
function formatNum(n) {
  return Number(n || 0).toLocaleString()
}

async function loadLogs() {
  loading.value = true
  try {
    const params = {
      page: query.page, size: query.size,
      username: query.username || undefined,
      httpMethod: query.httpMethod || undefined,
      keyword: query.keyword || undefined,
      success: query.success === '' || query.success === null ? undefined : query.success
    }
    const res = await govApi.operationLogs(params)
    records.value = res?.data?.list || []
    total.value = Number(res?.data?.total || 0)
  } catch (e) { /* 拦截器统一提示 */ }
  loading.value = false
}

function doSearch() { query.page = 1; loadLogs() }

async function loadAll() {
  loadLogs()
  try {
    const res = await govApi.supervision()
    supervision.value = res?.data || {}
  } catch (e) { /* ignore */ }
  try {
    const res = await govApi.matrix()
    matrix.value = res?.data || {}
    matrixLoaded.value = true
  } catch (e) { /* ignore */ }
}

onMounted(loadAll)
</script>

<style scoped>
.page-container { padding: 16px; }
.stat-row { margin-bottom: 16px; }
.stat-card {
  background: #fff; border-radius: 8px; padding: 16px;
  display: flex; align-items: center; gap: 12px;
  box-shadow: 0 1px 4px rgba(0,0,0,0.06);
}
.stat-icon { width: 46px; height: 46px; border-radius: 8px; color: #fff; display: flex; align-items: center; justify-content: center; flex-shrink: 0; }
.stat-value { font-size: 22px; font-weight: 700; color: #303133; line-height: 1.2; }
.stat-label { font-size: 12px; color: #909399; }
.table-card {
  background: #fff; border-radius: 8px; padding: 16px; margin-bottom: 16px;
  box-shadow: 0 1px 4px rgba(0,0,0,0.06);
}
.toolbar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
.matrix-card {
  background: #f8fafc; border: 1px solid #e4e7ed; border-radius: 8px;
  padding: 12px 14px; margin-bottom: 12px;
}
.matrix-title { font-weight: 600; margin-bottom: 8px; display: flex; align-items: center; gap: 8px; }
.matrix-section { margin-bottom: 6px; }
.matrix-label { font-size: 12px; font-weight: 600; margin-bottom: 2px; }
.matrix-label.can { color: #67c23a; }
.matrix-label.cannot { color: #f56c6c; }
.matrix-section ul { margin: 0; padding-left: 18px; font-size: 12px; color: #606266; }
.matrix-section li { line-height: 1.7; }
</style>
