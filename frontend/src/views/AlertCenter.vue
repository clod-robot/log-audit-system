<template>
  <div class="page-container">
    <!-- 统计卡片 -->
    <el-row :gutter="16" class="stat-row">
      <el-col :xs="12" :sm="6" v-for="s in statCards" :key="s.label">
        <div class="stat-card">
          <div class="stat-icon" :style="{ background: s.color }">
            <el-icon :size="26"><component :is="s.icon" /></el-icon>
          </div>
          <div class="stat-info">
            <div class="stat-value">{{ s.value }}</div>
            <div class="stat-label">{{ s.label }}</div>
          </div>
        </div>
      </el-col>
    </el-row>

    <!-- 检索栏 -->
    <div class="search-bar">
      <el-form :inline="true" :model="query">
        <el-form-item label="关键词">
          <el-input v-model="query.keyword" placeholder="告警标题/IP/账号" clearable
                    prefix-icon="Search" style="width:200px" />
        </el-form-item>
        <el-form-item label="威胁等级">
          <el-select v-model="query.threatLevel" placeholder="全部" clearable style="width:130px">
            <el-option v-for="l in levels" :key="l.v" :label="l.label" :value="l.v" />
          </el-select>
        </el-form-item>
        <el-form-item label="告警类型">
          <el-select v-model="query.alertType" placeholder="全部" clearable style="width:150px">
            <el-option v-for="t in alertTypes" :key="t" :label="t" :value="t" />
          </el-select>
        </el-form-item>
        <el-form-item label="处置状态">
          <el-select v-model="query.status" placeholder="全部" clearable style="width:130px">
            <el-option v-for="s in statusList" :key="s.v" :label="s.label" :value="s.v" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" icon="Search" @click="doSearch">查询</el-button>
          <el-button icon="Refresh" @click="resetSearch">重置</el-button>
        </el-form-item>
      </el-form>
    </div>

    <div class="table-card">
      <el-table :data="tableData" border stripe size="small" style="width:100%" :row-class-name="rowClass" v-loading="loading">
        <el-table-column type="selection" width="45" />
        <el-table-column prop="alertTitle" label="告警标题" min-width="180" />
        <el-table-column prop="threatLevel" label="等级" width="80" align="center">
          <template #default="{ row }">
            <el-tag :class="'tag-level-' + row.threatLevel" size="small" effect="dark">{{ levelText(row.threatLevel) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="alertType" label="告警类型" width="120" />
        <el-table-column prop="sourceIp" label="源IP" width="140" />
        <el-table-column prop="destIp" label="目的IP" width="140" />
        <el-table-column prop="userName" label="账号" width="100" />
        <el-table-column prop="assetName" label="资产" width="120" />
        <el-table-column prop="riskScore" label="风险分" width="80" align="center" />
        <el-table-column prop="eventTime" label="事件时间" width="165" :formatter="timeCell" />
        <el-table-column prop="status" label="状态" width="100" align="center">
          <template #default="{ row }">
            <el-tag :type="statusType(row.status)" size="small">{{ statusText(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="140" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="viewDetail(row)">详情</el-button>
            <el-button link type="success" size="small" v-if="row.status === 0" @click="handleAlert(row)">处置</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div class="pagination">
        <el-pagination v-model:current-page="page" v-model:page-size="size" :total="total"
          :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
          @current-change="loadAlerts" @size-change="loadAlerts" />
      </div>
    </div>

    <!-- 告警详情抽屉 -->
    <el-drawer v-model="detailVisible" title="告警详情" size="45%">
      <template v-if="current">
        <el-descriptions :column="2" border>
          <el-descriptions-item label="告警标题" :span="2">{{ current.alertTitle }}</el-descriptions-item>
          <el-descriptions-item label="事件ID">{{ current.eventId }}</el-descriptions-item>
          <el-descriptions-item label="告警类型">{{ current.alertType }}</el-descriptions-item>
          <el-descriptions-item label="威胁等级">
            <el-tag :class="'tag-level-' + current.threatLevel" effect="dark" size="small">{{ levelText(current.threatLevel) }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="风险分值">{{ current.riskScore }}</el-descriptions-item>
          <el-descriptions-item label="源IP">{{ current.sourceIp }}</el-descriptions-item>
          <el-descriptions-item label="目的IP">{{ current.destIp }}</el-descriptions-item>
          <el-descriptions-item label="账号">{{ current.userName }}</el-descriptions-item>
          <el-descriptions-item label="受影响资产">{{ current.assetName }}</el-descriptions-item>
          <el-descriptions-item label="命中规则">{{ current.ruleName }}</el-descriptions-item>
          <el-descriptions-item label="地理位置">{{ current.geoCountry }}-{{ current.geoCity }}</el-descriptions-item>
          <el-descriptions-item label="事件时间">{{ timeCell(current) }}</el-descriptions-item>
          <el-descriptions-item label="原始日志" :span="2">
            <code class="raw-code">{{ current.rawMessage }}</code>
          </el-descriptions-item>
        </el-descriptions>

        <div class="handle-section">
          <h4>应急响应建议</h4>
          <el-alert type="warning" :closable="false" show-icon
            :title="suggestion" />
        </div>
        <div class="drawer-footer" v-if="current.status === 0">
          <el-input v-model="handleRemark" placeholder="处置备注" style="margin-bottom:10px" />
          <div style="display:flex;gap:10px;justify-content:flex-end">
            <el-button @click="ignoreAlert">忽略</el-button>
            <el-button type="primary" @click="confirmHandle">确认处置</el-button>
          </div>
        </div>
        <div class="feedback-row">
          <span class="feedback-label">人工反馈：</span>
          <el-tag v-if="current.feedback" size="small" :type="current.feedback === 'TRUE_POSITIVE' ? 'success' : 'info'" style="margin-right:8px">
            {{ current.feedback === 'TRUE_POSITIVE' ? '真报' : '误报' }}
          </el-tag>
          <el-button size="small" type="success" plain @click="submitFeedback('TRUE_POSITIVE')">标记真报</el-button>
          <el-button size="small" type="info" plain @click="submitFeedback('FALSE_POSITIVE')">标记误报</el-button>
          <span class="feedback-hint">反馈进入规则误报率统计，用于误报治理</span>
        </div>
      </template>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { alertApi } from '@/api'

const levels = [
  { v: 5, label: '严重(5级)' }, { v: 4, label: '高危(4级)' },
  { v: 3, label: '中危(3级)' }, { v: 2, label: '低危(2级)' }, { v: 1, label: '信息(1级)' }
]
const alertTypes = ['暴力破解','账号异常','C&C通信','网络攻击','数据外泄','权限提升','恶意代码','数据库审计','合规基线']
const statusList = [{v:0,label:'未处理'},{v:1,label:'处理中'},{v:2,label:'已忽略'},{v:3,label:'已闭环'}]
const levelText = (l) => ({5:'严重',4:'高危',3:'中危',2:'低危',1:'信息'}[l] || '未知')
const statusText = (s) => ({0:'未处理',1:'处理中',2:'已忽略',3:'已闭环'}[s] || '未知')
const statusType = (s) => ({0:'danger',1:'warning',2:'info',3:'success'}[s])
const timeCell = (row) => row?.eventTime ? String(row.eventTime).replace('T', ' ').slice(0, 19) : '-'

const stats = reactive({ total: 0, pending: 0, high: 0, closed: 0 })
const statCards = computed(() => [
  { label: '告警总数', value: Number(stats.total).toLocaleString(), icon: 'Bell', color: 'linear-gradient(135deg,#1a56db,#409eff)' },
  { label: '待处置', value: stats.pending, icon: 'WarningFilled', color: 'linear-gradient(135deg,#d93026,#ef5350)' },
  { label: '高危以上', value: stats.high, icon: 'Top', color: 'linear-gradient(135deg,#ff7d00,#ffb74d)' },
  { label: '已闭环', value: stats.closed, icon: 'CircleCheck', color: 'linear-gradient(135deg,#009688,#4caf50)' }
])

const query = reactive({ keyword:'', threatLevel:'', alertType:'', status:'' })
const page = ref(1), size = ref(20)
const total = ref(0)
const tableData = ref([])
const loading = ref(false)
const detailVisible = ref(false), current = ref(null), handleRemark = ref('')

const suggestion = computed(() => {
  if (!current.value) return ''
  const map = {
    '暴力破解': '建议：立即封禁源IP、检查账号锁定策略、启用双因素认证、排查是否存在爆破成功记录。',
    'C&C通信': '建议：隔离受感染主机、抓取网络流量样本、检查DNS查询日志、更新威胁情报库。',
    '账号异常': '建议：核实登录地真实性、联系账号所有人确认、检查权限变更记录、强制修改密码。',
    '权限提升': '建议：检查提权命令上下文、审计sudoers配置、排查WebShell、检查计划任务与启动项。',
    '数据外泄': '建议：立即阻断外传通道、审计数据库操作日志、核查导出文件、评估数据泄露范围。',
    '网络攻击': '建议：确认攻击是否被拦截、检查目标系统漏洞、更新WAF规则、加强访问控制。'
  }
  return map[current.value.alertType] || '建议：结合原始日志与上下文进行溯源分析，评估影响范围后采取对应措施。'
})

async function loadAlerts() {
  loading.value = true
  try {
    const res = await alertApi.page({ ...query }, page.value, size.value)
    const data = res?.data || {}
    tableData.value = data.list || []
    total.value = Number(data.total || 0)
  } catch (e) {
    tableData.value = []
    total.value = 0
  } finally {
    loading.value = false
  }
}

async function loadStats() {
  try {
    const res = await alertApi.statistics()
    const data = res?.data || {}
    stats.total = Number(data.total || 0)
    stats.pending = Number(data.pending || 0)
    const byLevel = data.byLevel || []
    stats.high = byLevel
      .filter(x => Number(x.threatLevel) >= 4)
      .reduce((sum, x) => sum + Number(x.cnt || 0), 0)
  } catch (e) { /* 统计失败不影响列表 */ }
  try {
    const closed = await alertApi.page({ status: 3 }, 1, 1)
    stats.closed = Number(closed?.data?.total || 0)
  } catch (e) { /* ignore */ }
}

function viewDetail(row) { current.value = row; detailVisible.value = true; handleRemark.value = '' }
function handleAlert(row) { viewDetail(row) }

async function submitHandle(status) {
  if (!current.value) return
  try {
    await alertApi.handle(current.value.id, { status, remark: handleRemark.value.trim() })
    detailVisible.value = false
    ElMessage.success(status === 2 ? '告警已忽略' : '告警已处置闭环')
    await Promise.all([loadAlerts(), loadStats()])
  } catch (e) { /* 错误提示由请求拦截器处理 */ }
}
function confirmHandle() { submitHandle(3) }
async function submitFeedback(verdict) {
  if (!current.value) return
  let remark = ''
  if (verdict === 'FALSE_POSITIVE') {
    try {
      const r = await ElMessageBox.prompt('填写判误报依据（可选，记入处置备注）', '标记误报', {
        inputType: 'textarea', confirmButtonText: '确认', cancelButtonText: '取消'
      })
      remark = (r.value || '').trim()
    } catch (e) { return }
  }
  try {
    await alertApi.feedback(current.value.id, { verdict, remark })
    ElMessage.success(verdict === 'FALSE_POSITIVE' ? '已标记为误报' : '已标记为真报')
    detailVisible.value = false
    await Promise.all([loadAlerts(), loadStats()])
  } catch (e) { /* 拦截器提示 */ }
}
function ignoreAlert() { submitHandle(2) }
function doSearch() {
  if (page.value !== 1) {
    page.value = 1
  } else {
    loadAlerts()
  }
}
function resetSearch() {
  Object.assign(query, { keyword:'', threatLevel:'', alertType:'', status:'' })
  doSearch()
}
function rowClass({ row }) { return row.status === 0 && row.threatLevel >= 4 ? 'high-risk-row' : '' }
onMounted(() => { loadAlerts(); loadStats() })
</script>

<style scoped>
.stat-row { margin-bottom: 16px; }
.pagination { display: flex; justify-content: flex-end; margin-top: 16px; }
.raw-code { background:#f5f7fa; padding:6px 10px; border-radius:4px; font-family:monospace; font-size:12px; color:#c7254e; word-break:break-all; }
.handle-section { margin-top: 24px; }
.handle-section h4 { margin: 0 0 10px; font-size: 14px; }
.drawer-footer { margin-top: 24px; padding-top: 16px; border-top: 1px solid #ebeef5; }
.feedback-row { margin-top: 16px; padding-top: 12px; border-top: 1px dashed #ebeef5; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.feedback-label { font-size: 13px; color: #606266; }
.feedback-hint { font-size: 12px; color: #909399; }
.feedback-row { margin-top: 16px; padding-top: 12px; border-top: 1px dashed #ebeef5; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.feedback-label { font-size: 13px; color: #606266; }
.feedback-hint { font-size: 12px; color: #909399; }
:deep(.high-risk-row) { background: #fef0f0 !important; }
</style>
