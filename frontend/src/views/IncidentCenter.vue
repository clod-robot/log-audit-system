<template>
  <div class="page-container">
    <div class="page-head">
      <div>
        <h2>事件中心</h2>
        <p class="page-sub">告警按「同实体 / 同规则族 / 同 ATT&amp;CK 战术」自动归并为安全事件，支持状态机流转、责任人、SLA、时间线与闭环备注。</p>
      </div>
      <div class="head-actions">
        <el-button :icon="Refresh" :loading="loading" @click="refreshAll">刷新</el-button>
      </div>
    </div>

    <!-- 运营指标 -->
    <el-row :gutter="12" class="stat-row">
      <el-col :xs="12" :sm="8" :md="4" v-for="c in overviewCards" :key="c.label">
        <div class="stat-card">
          <div class="stat-value" :style="{ color: c.color }">{{ c.value }}</div>
          <div class="stat-label">{{ c.label }}</div>
        </div>
      </el-col>
    </el-row>

    <el-tabs v-model="activeTab" class="main-tabs">
      <!-- ============ 事件列表 ============ -->
      <el-tab-pane label="事件列表" name="incidents">
        <div class="search-bar">
          <el-form :inline="true" :model="query">
            <el-form-item label="关键词">
              <el-input v-model="query.keyword" placeholder="事件编号/标题/IP/账号/责任人" clearable
                        prefix-icon="Search" style="width:230px" @keyup.enter="doSearch" />
            </el-form-item>
            <el-form-item label="状态">
              <el-select v-model="query.status" placeholder="全部" clearable style="width:140px">
                <el-option v-for="s in statusList" :key="s.v" :label="s.label" :value="s.v" />
              </el-select>
            </el-form-item>
            <el-form-item label="严重度">
              <el-select v-model="query.severity" placeholder="全部" clearable style="width:120px">
                <el-option v-for="l in levels" :key="l.v" :label="l.label" :value="l.v" />
              </el-select>
            </el-form-item>
            <el-form-item label="责任人">
              <el-input v-model="query.assignee" placeholder="责任人账号" clearable style="width:140px" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" icon="Search" @click="doSearch">查询</el-button>
              <el-button icon="Refresh" @click="resetQuery">重置</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="table-card">
          <el-table :data="incidents" border stripe size="small" style="width:100%" v-loading="loading">
            <el-table-column prop="incidentNo" label="事件编号" width="185" />
            <el-table-column prop="title" label="标题" min-width="190" show-overflow-tooltip />
            <el-table-column prop="severity" label="严重度" width="85" align="center">
              <template #default="{ row }">
                <el-tag :type="severityType(row.severity)" size="small" effect="dark">{{ severityText(row.severity) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="status" label="状态" width="100" align="center">
              <template #default="{ row }">
                <el-tag :type="statusType(row.status)" size="small">{{ statusText(row.status) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="ruleFamily" label="规则族" width="110" show-overflow-tooltip />
            <el-table-column label="ATT&amp;CK 战术" width="150" show-overflow-tooltip>
              <template #default="{ row }">{{ row.attackTactic || '-' }}</template>
            </el-table-column>
            <el-table-column label="主实体" min-width="180" show-overflow-tooltip>
              <template #default="{ row }">{{ entityText(row) }}</template>
            </el-table-column>
            <el-table-column prop="alertCount" label="告警数" width="80" align="center" sortable />
            <el-table-column label="最近告警" width="160">
              <template #default="{ row }">{{ fmt(row.lastAlertTime) }}</template>
            </el-table-column>
            <el-table-column label="SLA 截止" width="175">
              <template #default="{ row }">
                <span>{{ fmt(row.slaDueTime) }}</span>
                <el-tag v-if="isOverdue(row)" type="danger" size="small" effect="plain" style="margin-left:4px">超时</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="assignee" label="责任人" width="100">
              <template #default="{ row }">{{ row.assignee || '-' }}</template>
            </el-table-column>
            <el-table-column label="操作" width="90" fixed="right">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="openDetail(row)">详情</el-button>
              </template>
            </el-table-column>
          </el-table>
          <div class="pagination">
            <el-pagination v-model:current-page="page" v-model:page-size="size" :total="total"
              :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
              @current-change="loadIncidents" @size-change="loadIncidents" />
          </div>
        </div>
      </el-tab-pane>

      <!-- ============ 误报治理 ============ -->
      <el-tab-pane label="误报治理" name="governance">
        <div class="toolbar-row">
          <span class="toolbar-label">统计窗口</span>
          <el-select v-model="govDays" style="width:120px" @change="loadGovernance">
            <el-option :value="7" label="近 7 天" />
            <el-option :value="30" label="近 30 天" />
            <el-option :value="90" label="近 90 天" />
          </el-select>
          <el-button :icon="Refresh" @click="loadGovernance">刷新</el-button>
          <span class="hint">误报率 = 判误报数 / 窗口内告警总数；MTTD 取告警 eventTime→createTime 均值，MTTR 取事件闭环用时均值。</span>
        </div>
        <el-row :gutter="12" class="stat-row">
          <el-col :xs="12" :sm="8" :md="4"><div class="stat-card"><div class="stat-value">{{ gov.overview.total ?? 0 }}</div><div class="stat-label">告警总量</div></div></el-col>
          <el-col :xs="12" :sm="8" :md="4"><div class="stat-card"><div class="stat-value" style="color:#009688">{{ gov.overview.tp ?? 0 }}</div><div class="stat-label">真报</div></div></el-col>
          <el-col :xs="12" :sm="8" :md="4"><div class="stat-card"><div class="stat-value" style="color:#d93026">{{ gov.overview.fp ?? 0 }}</div><div class="stat-label">误报</div></div></el-col>
          <el-col :xs="12" :sm="8" :md="4"><div class="stat-card"><div class="stat-value" style="color:#e6a23c">{{ gov.overview.fpRate ?? 0 }}%</div><div class="stat-label">误报率</div></div></el-col>
          <el-col :xs="12" :sm="8" :md="4"><div class="stat-card"><div class="stat-value">{{ fmtSec(gov.overview.mttdSeconds) }}</div><div class="stat-label">平均 MTTD</div></div></el-col>
          <el-col :xs="12" :sm="8" :md="4"><div class="stat-card"><div class="stat-value">{{ fmtSec(gov.overview.mttrSeconds) }}</div><div class="stat-label">平均 MTTR</div></div></el-col>
        </el-row>
        <div class="table-card">
          <div class="card-title">规则误报率排行（按告警量倒序）</div>
          <el-table :data="gov.rules" border stripe size="small" style="width:100%" v-loading="govLoading">
            <el-table-column type="index" label="#" width="55" />
            <el-table-column prop="ruleName" label="规则" min-width="230" show-overflow-tooltip />
            <el-table-column prop="total" label="告警数" width="90" align="center" sortable />
            <el-table-column prop="tp" label="真报" width="80" align="center" />
            <el-table-column prop="fp" label="误报" width="80" align="center" />
            <el-table-column prop="undecided" label="未反馈" width="85" align="center" />
            <el-table-column label="误报率" width="200">
              <template #default="{ row }">
                <el-progress :percentage="Number(row.fpRate || 0)" :stroke-width="10"
                  :color="row.fpRate >= 50 ? '#d93026' : (row.fpRate >= 20 ? '#e6a23c' : '#009688')" />
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <!-- ============ 抑制规则 ============ -->
      <el-tab-pane label="抑制规则" name="suppressions">
        <div class="toolbar-row">
          <span class="hint">命中抑制规则的告警不会生成（不占去重键、不计规则命中），到期自动失效；至少填写一个限定条件。</span>
          <div style="flex:1"></div>
          <el-button type="primary" icon="Plus" @click="openSupDialog()">新增抑制规则</el-button>
        </div>
        <div class="table-card">
          <el-table :data="suppressions" border stripe size="small" style="width:100%" v-loading="supLoading">
            <el-table-column prop="name" label="名称" min-width="150" show-overflow-tooltip />
            <el-table-column label="限定条件" min-width="240">
              <template #default="{ row }">
                <el-tag v-if="row.ruleId" size="small" type="warning" style="margin-right:4px">ruleId={{ row.ruleId }}</el-tag>
                <el-tag v-if="row.ruleCode" size="small" type="warning" style="margin-right:4px">规则={{ row.ruleCode }}</el-tag>
                <el-tag v-if="row.sourceIp" size="small" style="margin-right:4px">IP={{ row.sourceIp }}</el-tag>
                <el-tag v-if="row.userName" size="small" style="margin-right:4px">账号={{ row.userName }}</el-tag>
                <el-tag v-if="row.assetName" size="small" style="margin-right:4px">资产={{ row.assetName }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="reason" label="原因" min-width="150" show-overflow-tooltip />
            <el-table-column prop="suppressedCount" label="已抑制" width="85" align="center" />
            <el-table-column label="过期时间" width="165">
              <template #default="{ row }">
                {{ fmt(row.expireTime) }}
                <el-tag v-if="isExpired(row)" type="info" size="small" style="margin-left:4px">已过期</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="createdBy" label="创建人" width="100" />
            <el-table-column label="启用" width="80" align="center">
              <template #default="{ row }">
                <el-switch :model-value="row.enabled === 1" @change="v => toggleSup(row, v)" />
              </template>
            </el-table-column>
            <el-table-column label="操作" width="120" fixed="right">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="openSupDialog(row)">编辑</el-button>
                <el-button link type="danger" size="small" @click="deleteSup(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>

    <!-- 事件详情抽屉 -->
    <el-drawer v-model="detailVisible" title="事件详情" size="58%">
      <template v-if="detail.incident">
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="事件编号">{{ detail.incident.incidentNo }}</el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag :type="statusType(detail.incident.status)" size="small">{{ statusText(detail.incident.status) }}</el-tag>
            <el-tag v-if="detail.overdue" type="danger" size="small" style="margin-left:6px">SLA 超时</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="标题" :span="2">{{ detail.incident.title }}</el-descriptions-item>
          <el-descriptions-item label="严重度">
            <el-tag :type="severityType(detail.incident.severity)" size="small" effect="dark">{{ severityText(detail.incident.severity) }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="责任人">{{ detail.incident.assignee || '未指派' }}</el-descriptions-item>
          <el-descriptions-item label="规则族">{{ detail.incident.ruleFamily || '-' }}</el-descriptions-item>
          <el-descriptions-item label="ATT&CK 战术">{{ detail.incident.attackTactic || '-' }}</el-descriptions-item>
          <el-descriptions-item label="主实体" :span="2">{{ entityText(detail.incident) }}</el-descriptions-item>
          <el-descriptions-item label="告警数">{{ detail.incident.alertCount }}</el-descriptions-item>
          <el-descriptions-item label="SLA 截止">{{ fmt(detail.incident.slaDueTime) }}</el-descriptions-item>
          <el-descriptions-item label="首条告警">{{ fmt(detail.incident.firstAlertTime) }}</el-descriptions-item>
          <el-descriptions-item label="最近告警">{{ fmt(detail.incident.lastAlertTime) }}</el-descriptions-item>
          <el-descriptions-item v-if="detail.incident.closeRemark" label="闭环备注" :span="2">{{ detail.incident.closeRemark }}</el-descriptions-item>
          <el-descriptions-item v-if="detail.incident.closedBy" label="闭环人">{{ detail.incident.closedBy }}</el-descriptions-item>
          <el-descriptions-item v-if="detail.incident.closeTime" label="闭环时间">{{ fmt(detail.incident.closeTime) }}</el-descriptions-item>
        </el-descriptions>

        <!-- 处置操作 -->
        <div class="action-bar">
          <el-button v-for="t in nextStatuses(detail.incident.status)" :key="t" size="small"
            :type="t === 'CLOSED' ? 'success' : (t === 'FALSE_POSITIVE' ? 'warning' : 'primary')"
            @click="changeStatus(t)">{{ actionLabel(t) }}</el-button>
          <el-button size="small" icon="User" @click="assignIncident">指派责任人</el-button>
        </div>

        <div class="note-box">
          <el-input v-model="noteText" type="textarea" :rows="2" maxlength="1000" show-word-limit placeholder="追加处置备注 / 排查记录（写入时间线）" />
          <el-button type="primary" size="small" style="margin-top:8px" :disabled="!noteText.trim()" @click="submitNote">添加备注</el-button>
        </div>

        <el-tabs v-model="detailTab" class="detail-tabs">
          <el-tab-pane :label="`时间线 (${detail.timeline.length})`" name="timeline">
            <el-timeline v-if="detail.timeline.length">
              <el-timeline-item v-for="t in detail.timeline" :key="t.id" :timestamp="fmt(t.createTime)"
                :type="timelineType(t.itemType)" placement="top">
                <div class="tl-content">
                  <el-tag size="small" effect="plain">{{ timelineLabel(t.itemType) }}</el-tag>
                  <span class="tl-text">{{ t.content }}</span>
                  <span class="tl-op">{{ t.operator }}</span>
                </div>
              </el-timeline-item>
            </el-timeline>
            <el-empty v-else description="暂无时间线" :image-size="60" />
          </el-tab-pane>
          <el-tab-pane :label="`关联告警 (${detail.alerts.length})`" name="alerts">
            <el-table :data="detail.alerts" border stripe size="small" max-height="360">
              <el-table-column prop="alertTitle" label="告警标题" min-width="170" show-overflow-tooltip />
              <el-table-column prop="threatLevel" label="等级" width="70" align="center" />
              <el-table-column prop="sourceIp" label="源IP" width="125" />
              <el-table-column prop="userName" label="账号" width="95" />
              <el-table-column label="事件时间" width="155">
                <template #default="{ row }">{{ fmt(row.eventTime) }}</template>
              </el-table-column>
              <el-table-column label="状态" width="85" align="center">
                <template #default="{ row }">{{ alertStatusText(row.status) }}</template>
              </el-table-column>
              <el-table-column prop="rawMessage" label="原始摘要" min-width="180" show-overflow-tooltip />
            </el-table>
          </el-tab-pane>
        </el-tabs>
      </template>
    </el-drawer>

    <!-- 抑制规则编辑 -->
    <el-dialog v-model="supDialog" :title="supForm.id ? '编辑抑制规则' : '新增抑制规则'" width="560px">
      <el-form :model="supForm" label-width="110px">
        <el-form-item label="名称" required>
          <el-input v-model="supForm.name" maxlength="128" placeholder="如：授权的漏扫器告警" />
        </el-form-item>
        <el-form-item label="规则编码">
          <el-input v-model="supForm.ruleCode" maxlength="64" placeholder="如 CUSTOM-XXXX / IOC-ip（可空）" />
        </el-form-item>
        <el-form-item label="规则 ID">
          <el-input v-model="supForm.ruleId" placeholder="数字 ID（可空）" />
        </el-form-item>
        <el-row :gutter="12">
          <el-col :span="12"><el-form-item label="源 IP"><el-input v-model="supForm.sourceIp" placeholder="可空" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item label="账号"><el-input v-model="supForm.userName" placeholder="可空" /></el-form-item></el-col>
        </el-row>
        <el-form-item label="资产名称">
          <el-input v-model="supForm.assetName" placeholder="可空" />
        </el-form-item>
        <el-form-item label="过期时间" required>
          <el-date-picker v-model="supForm.expireTime" type="datetime" value-format="YYYY-MM-DDTHH:mm:ss"
            placeholder="必须晚于当前时间" style="width:100%" />
        </el-form-item>
        <el-form-item label="原因">
          <el-input v-model="supForm.reason" type="textarea" :rows="2" maxlength="500" />
        </el-form-item>
        <el-form-item label="启用">
          <el-switch v-model="supForm.enabled" :active-value="1" :inactive-value="0" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="supDialog = false">取消</el-button>
        <el-button type="primary" @click="saveSup">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { incidentApi, alertApi, suppressionApi } from '@/api'

const activeTab = ref('incidents')
const loading = ref(false)
const levels = [{ v: 5, label: '严重' }, { v: 4, label: '高危' }, { v: 3, label: '中危' }, { v: 2, label: '低危' }, { v: 1, label: '信息' }]
const statusList = [
  { v: 'NEW', label: '新建' }, { v: 'IN_PROGRESS', label: '处理中' },
  { v: 'CLOSED', label: '已闭环' }, { v: 'FALSE_POSITIVE', label: '误报' }
]
const TRANSITIONS = {
  NEW: ['IN_PROGRESS', 'CLOSED', 'FALSE_POSITIVE'],
  IN_PROGRESS: ['CLOSED', 'FALSE_POSITIVE'],
  CLOSED: ['IN_PROGRESS', 'FALSE_POSITIVE'],
  FALSE_POSITIVE: ['IN_PROGRESS']
}
const ACTION_LABEL = { IN_PROGRESS: '开始处理', CLOSED: '闭环', FALSE_POSITIVE: '标记误报' }

const statusText = (s) => ({ NEW: '新建', IN_PROGRESS: '处理中', CLOSED: '已闭环', FALSE_POSITIVE: '误报' }[s] || s)
const statusType = (s) => ({ NEW: 'danger', IN_PROGRESS: 'warning', CLOSED: 'success', FALSE_POSITIVE: 'info' }[s] || 'info')
const severityText = (l) => ({ 5: '严重', 4: '高危', 3: '中危', 2: '低危', 1: '信息' }[l] || '未知')
const severityType = (l) => ({ 5: 'danger', 4: 'danger', 3: 'warning', 2: 'success', 1: 'info' }[l] || 'info')
const alertStatusText = (s) => ({ 0: '未处理', 1: '处理中', 2: '已忽略', 3: '已闭环' }[s] || '-')
const timelineLabel = (t) => ({ ALERT: '告警', NOTE: '备注', STATUS: '状态', ASSIGN: '指派' }[t] || t)
const timelineType = (t) => ({ ALERT: 'danger', NOTE: 'primary', STATUS: 'success', ASSIGN: 'warning' }[t] || 'info')
const fmt = (v) => (v ? String(v).replace('T', ' ').slice(0, 19) : '-')
const fmtSec = (s) => {
  const n = Number(s || 0)
  if (!n) return '0s'
  if (n < 60) return `${n}s`
  if (n < 3600) return `${Math.floor(n / 60)}m${n % 60}s`
  return `${(n / 3600).toFixed(1)}h`
}
const entityText = (row) => {
  const parts = []
  if (row.sourceIp) parts.push('IP ' + row.sourceIp)
  if (row.userName) parts.push('账号 ' + row.userName)
  if (row.assetName) parts.push('资产 ' + row.assetName)
  return parts.length ? parts.join(' / ') : '-'
}
const isOverdue = (row) => row.slaDueTime && ['NEW', 'IN_PROGRESS'].includes(row.status) && new Date(row.slaDueTime).getTime() < Date.now()
const isExpired = (row) => row.expireTime && new Date(row.expireTime).getTime() <= Date.now()
const nextStatuses = (s) => TRANSITIONS[s] || []
const actionLabel = (t) => (t === 'IN_PROGRESS' ? '流转为处理中' : ACTION_LABEL[t])

// ==================== 事件列表 ====================
const query = reactive({ keyword: '', status: '', severity: '', assignee: '' })
const page = ref(1), size = ref(20), total = ref(0)
const incidents = ref([])

async function loadIncidents() {
  loading.value = true
  try {
    const body = {}
    if (query.keyword) body.keyword = query.keyword
    if (query.status) body.status = query.status
    if (query.severity !== '' && query.severity !== null && query.severity !== undefined) body.severity = query.severity
    if (query.assignee) body.assignee = query.assignee
    const res = await incidentApi.page(body, page.value, size.value)
    const data = res?.data || {}
    incidents.value = data.list || []
    total.value = Number(data.total || 0)
  } catch (e) {
    incidents.value = []
    total.value = 0
  } finally {
    loading.value = false
  }
}
function doSearch() {
  if (page.value !== 1) page.value = 1
  else loadIncidents()
}
function resetQuery() {
  Object.assign(query, { keyword: '', status: '', severity: '', assignee: '' })
  doSearch()
}

// ==================== 概览指标 ====================
const incidentStats = reactive({ open: 0, overdue: 0, mttrSeconds: 0 })
const gov = reactive({ overview: {}, rules: [] })
const govDays = ref(30)
const govLoading = ref(false)

const overviewCards = computed(() => [
  { label: '未闭环事件', value: incidentStats.open, color: '#d93026' },
  { label: 'SLA 超时', value: incidentStats.overdue, color: '#e6a23c' },
  { label: '平均 MTTR', value: fmtSec(incidentStats.mttrSeconds), color: '#409eff' },
  { label: '平均 MTTD', value: fmtSec(gov.overview.mttdSeconds), color: '#009688' },
  { label: '误报率', value: `${gov.overview.fpRate ?? 0}%`, color: '#606266' },
  { label: '生效抑制规则', value: gov.overview.activeSuppressions ?? 0, color: '#7c3aed' }
])

async function loadIncidentStats() {
  try {
    const res = await incidentApi.statistics(30)
    const d = res?.data || {}
    incidentStats.open = Number(d.open || 0)
    incidentStats.overdue = Number(d.overdue || 0)
    incidentStats.mttrSeconds = Number(d.mttrSeconds || 0)
  } catch (e) { /* ignore */ }
}

async function loadGovernance() {
  govLoading.value = true
  try {
    const [ov, rules] = await Promise.all([
      alertApi.governanceOverview(govDays.value),
      alertApi.governanceRules(govDays.value, 10)
    ])
    gov.overview = ov?.data || {}
    gov.rules = rules?.data || []
  } catch (e) {
    gov.overview = {}
    gov.rules = []
  } finally {
    govLoading.value = false
  }
}

// ==================== 详情 / 流转 ====================
const detailVisible = ref(false)
const detailTab = ref('timeline')
const detail = reactive({ incident: null, timeline: [], alerts: [], overdue: false })
const noteText = ref('')

async function openDetail(row) {
  detailVisible.value = true
  detailTab.value = 'timeline'
  noteText.value = ''
  await loadDetail(row.id)
}
async function loadDetail(id) {
  try {
    const res = await incidentApi.detail(id)
    const d = res?.data || {}
    detail.incident = d.incident || null
    detail.timeline = d.timeline || []
    detail.alerts = d.alerts || []
    detail.overdue = !!d.overdue
  } catch (e) { /* 错误由拦截器提示 */ }
}
async function refreshAll() {
  await Promise.all([loadIncidents(), loadIncidentStats(), loadGovernance(), loadSuppressions()])
}

async function changeStatus(target) {
  if (!detail.incident) return
  let remark = ''
  if (target === 'CLOSED' || target === 'FALSE_POSITIVE') {
    try {
      const r = await ElMessageBox.prompt(
        target === 'CLOSED' ? '请填写闭环备注（处置结果/根因/加固措施）' : '请填写判定误报的依据',
        target === 'CLOSED' ? '事件闭环' : '标记为误报',
        {
          inputType: 'textarea',
          inputValidator: (v) => (v && v.trim() ? true : '备注必填（最长 1000 字）'),
          confirmButtonText: '确认', cancelButtonText: '取消'
        })
      remark = (r.value || '').trim()
    } catch (e) { return }
  } else if (target === 'IN_PROGRESS') {
    try {
      const r = await ElMessageBox.prompt('可选：填写重新打开的原因', '流转为处理中', {
        inputType: 'textarea', confirmButtonText: '确认', cancelButtonText: '取消'
      })
      remark = (r.value || '').trim()
    } catch (e) { return }
  }
  try {
    await incidentApi.changeStatus(detail.incident.id, { status: target, remark })
    ElMessage.success(`已流转为「${statusText(target)}」`)
    await Promise.all([loadDetail(detail.incident.id), loadIncidents(), loadIncidentStats(), loadGovernance()])
  } catch (e) { /* ignore */ }
}

async function assignIncident() {
  if (!detail.incident) return
  let assignee
  try {
    const r = await ElMessageBox.prompt('责任人账号（最长 64 字符）', '指派责任人', {
      inputValue: detail.incident.assignee || '',
      inputValidator: (v) => (v && v.trim() ? true : '责任人不能为空'),
      confirmButtonText: '确认', cancelButtonText: '取消'
    })
    assignee = r.value.trim()
  } catch (e) { return }
  try {
    await incidentApi.assign(detail.incident.id, { assignee })
    ElMessage.success('责任人已更新')
    await Promise.all([loadDetail(detail.incident.id), loadIncidents()])
  } catch (e) { /* ignore */ }
}

async function submitNote() {
  if (!detail.incident || !noteText.value.trim()) return
  try {
    await incidentApi.note(detail.incident.id, { content: noteText.value.trim() })
    noteText.value = ''
    ElMessage.success('备注已添加')
    await loadDetail(detail.incident.id)
  } catch (e) { /* ignore */ }
}

// ==================== 抑制规则 ====================
const suppressions = ref([])
const supLoading = ref(false)
const supDialog = ref(false)
const supForm = reactive({ id: null, name: '', ruleCode: '', ruleId: '', sourceIp: '', userName: '', assetName: '', expireTime: '', reason: '', enabled: 1 })

async function loadSuppressions() {
  supLoading.value = true
  try {
    const res = await suppressionApi.list()
    suppressions.value = res?.data || []
  } catch (e) {
    suppressions.value = []
  } finally {
    supLoading.value = false
  }
}
function openSupDialog(row) {
  Object.assign(supForm, {
    id: row?.id ?? null, name: row?.name || '', ruleCode: row?.ruleCode || '',
    ruleId: row?.ruleId ?? '', sourceIp: row?.sourceIp || '', userName: row?.userName || '',
    assetName: row?.assetName || '', expireTime: row?.expireTime ? String(row.expireTime).slice(0, 19) : '',
    reason: row?.reason || '', enabled: row?.enabled ?? 1
  })
  supDialog.value = true
}
async function saveSup() {
  if (!supForm.name.trim()) { ElMessage.warning('请填写名称'); return }
  if (!supForm.expireTime) { ElMessage.warning('请选择过期时间'); return }
  const payload = {
    name: supForm.name.trim(), ruleCode: supForm.ruleCode.trim() || null,
    ruleId: supForm.ruleId === '' ? null : Number(supForm.ruleId),
    sourceIp: supForm.sourceIp.trim() || null, userName: supForm.userName.trim() || null,
    assetName: supForm.assetName.trim() || null, expireTime: supForm.expireTime, reason: supForm.reason || null,
    enabled: supForm.enabled
  }
  if (supForm.ruleId !== '' && (!Number.isFinite(payload.ruleId) || payload.ruleId < 1)) {
    ElMessage.warning('规则 ID 必须为正整数'); return
  }
  try {
    if (supForm.id) await suppressionApi.update(supForm.id, payload)
    else await suppressionApi.create(payload)
    supDialog.value = false
    ElMessage.success('抑制规则已保存')
    await loadSuppressions()
  } catch (e) { /* ignore */ }
}
async function toggleSup(row, v) {
  const target = v ? 1 : 0
  try {
    await suppressionApi.toggle(row.id, !!target)
    row.enabled = target
    ElMessage.success(target ? '已启用' : '已停用')
  } catch (e) { /* ignore */ }
}
function deleteSup(row) {
  ElMessageBox.confirm(`确认删除抑制规则「${row.name}」？`, '提示', { type: 'warning' }).then(async () => {
    try {
      await suppressionApi.remove(row.id)
      ElMessage.success('已删除')
      await loadSuppressions()
    } catch (e) { /* ignore */ }
  }).catch(() => {})
}

onMounted(() => { refreshAll() })
</script>

<style scoped>
.page-head { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 16px; }
.page-head h2 { margin: 0 0 4px; font-size: 18px; }
.page-sub { margin: 0; color: #909399; font-size: 12px; max-width: 760px; line-height: 1.6; }
.stat-row { margin-bottom: 14px; }
.stat-card { background: #fff; border: 1px solid #ebeef5; border-radius: 6px; padding: 14px 16px; margin-bottom: 10px; }
.stat-value { font-size: 22px; font-weight: 600; line-height: 1.2; }
.stat-label { margin-top: 6px; color: #909399; font-size: 12px; }
.toolbar-row { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
.toolbar-label { color: #606266; font-size: 13px; }
.hint { color: #909399; font-size: 12px; }
.card-title { font-size: 13px; font-weight: 600; padding: 10px 12px; border-bottom: 1px solid #ebeef5; }
.pagination { display: flex; justify-content: flex-end; margin-top: 16px; }
.action-bar { margin-top: 16px; display: flex; gap: 8px; flex-wrap: wrap; }
.note-box { margin-top: 14px; padding: 12px; background: #f8fafc; border-radius: 6px; }
.detail-tabs { margin-top: 16px; }
.tl-content { display: flex; align-items: baseline; gap: 8px; flex-wrap: wrap; }
.tl-text { color: #303133; font-size: 13px; word-break: break-all; }
.tl-op { color: #909399; font-size: 12px; }
</style>
