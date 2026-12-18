<template>
  <div class="page-container">
    <div class="search-bar">
      <el-form :inline="true" :model="query" label-width="70px">
        <el-form-item label="时间范围">
          <el-date-picker v-model="timeRange" type="datetimerange" range-separator="至"
            start-placeholder="开始时间" end-placeholder="结束时间" value-format="YYYY-MM-DD HH:mm:ss"
            :shortcuts="shortcuts" style="width:340px" />
        </el-form-item>
        <el-form-item label="关键词">
          <el-input v-model="query.keyword" placeholder="原文/事件/账号/IP" clearable style="width:180px" />
        </el-form-item>
        <el-form-item label="源地址">
          <el-input v-model="query.sourceIp" placeholder="源IP" clearable style="width:130px" />
        </el-form-item>
        <el-form-item label="目的地址">
          <el-input v-model="query.destIp" placeholder="目的IP" clearable style="width:130px" />
        </el-form-item>
        <el-form-item label="事件类型">
          <el-input v-model="query.eventCategory" placeholder="分类" clearable style="width:120px" />
        </el-form-item>
        <el-form-item label="等级">
          <el-select v-model="query.threatLevel" placeholder="全部" clearable style="width:100px">
            <el-option v-for="l in [1,2,3,4,5]" :key="l" :label="'等级'+l" :value="l" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" icon="Search" :loading="loading" @click="doSearch">组合检索</el-button>
        </el-form-item>
      </el-form>
      <div class="rule-summary">
        <el-tag effect="plain">命中 {{ total.toLocaleString() }} 条</el-tag>
        <el-tag type="success" effect="plain">检索耗时 {{ elapsedMs }} ms</el-tag>
        <el-tag type="info" effect="plain">扩展维度字典 {{ dimFields.length }} 项</el-tag>
        <el-tag type="warning" effect="plain">当前组合条件 {{ conds.length }} 条</el-tag>
      </div>
    </div>

    <div class="table-card">
      <!-- 200+ 维度组合条件 -->
      <div class="dim-builder">
        <div class="dim-head">
          <b>200+ 扩展维度组合过滤</b>
          <el-button link type="primary" icon="Plus" @click="addCond">添加条件</el-button>
          <span class="dim-hint">字段来自日志范式化维度字典；值自动参数化绑定，杜绝 SQL 注入</span>
        </div>
        <div v-for="(c, i) in conds" :key="i" class="cond-row">
          <el-select v-model="c.field" filterable allow-create default-first-option placeholder="选择或输入维度字段"
                     style="width:260px">
            <el-option v-for="f in dimFields" :key="f" :label="f" :value="f" />
          </el-select>
          <el-select v-model="c.op" style="width:100px">
            <el-option label="等于" value="eq" />
            <el-option label="包含" value="like" />
            <el-option label="不等于" value="neq" />
            <el-option label="大于" value="gt" />
            <el-option label="小于" value="lt" />
          </el-select>
          <el-input v-model="c.value" placeholder="值" style="width:220px" @keyup.enter="doSearch" />
          <el-button link type="danger" icon="Delete" @click="conds.splice(i, 1)" />
        </div>
      </div>

      <el-tabs v-model="activeTab">
        <!-- 检索结果 -->
        <el-tab-pane label="检索结果" name="results">
          <el-table :data="rows" border stripe size="small" style="width:100%" v-loading="loading">
            <el-table-column prop="logTime" label="日志时间" width="160" show-overflow-tooltip />
            <el-table-column prop="eventId" label="事件ID" width="140" show-overflow-tooltip />
            <el-table-column prop="eventName" label="事件名称" width="150" show-overflow-tooltip />
            <el-table-column prop="eventCategory" label="分类" width="110" show-overflow-tooltip />
            <el-table-column prop="sourceIp" label="源IP" width="130" show-overflow-tooltip />
            <el-table-column prop="destIp" label="目的IP" width="130" show-overflow-tooltip />
            <el-table-column prop="userName" label="账号" width="100" show-overflow-tooltip />
            <el-table-column prop="hostName" label="主机" width="120" show-overflow-tooltip />
            <el-table-column prop="threatLevel" label="等级" width="80" align="center">
              <template #default="{ row }">
                <el-tag :class="'tag-level-' + row.threatLevel" size="small" effect="dark">{{ levelText(row.threatLevel) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="riskScore" label="风险" width="70" align="center" />
            <el-table-column prop="parseStatus" label="解析" width="100" align="center" />
            <el-table-column label="操作" width="80" fixed="right">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="showRaw(row)">原文</el-button>
              </template>
            </el-table-column>
          </el-table>
          <div class="pagination">
            <el-pagination v-model:current-page="page" v-model:page-size="size" :total="total"
              :page-sizes="[20,50,100,200]" layout="total, sizes, prev, pager, next, jumper"
              @current-change="doSearch" @size-change="doSearch" />
          </div>
        </el-tab-pane>

        <!-- 事件时间轴 -->
        <el-tab-pane label="事件时间轴" name="timeline">
          <el-button icon="Refresh" style="margin-bottom:12px" @click="loadTimeline">生成时间轴</el-button>
          <el-timeline v-if="timelineRows.length">
            <el-timeline-item v-for="l in timelineRows" :key="l.id" :timestamp="l.logTime" placement="top"
              :type="l.threatLevel >= 4 ? 'danger' : 'primary'">
              <b>{{ l.eventName }}</b> · {{ l.sourceIp }} → {{ l.destIp }} · {{ l.userName || '未知账号' }} · {{ l.hostName }}
              <div class="timeline-msg">{{ l.rawMessage }}</div>
            </el-timeline-item>
          </el-timeline>
          <el-empty v-else description="点击生成时间轴，按时间正序展示当前条件事件（最多500条）" />
        </el-tab-pane>

        <!-- 检索历史 -->
        <el-tab-pane label="检索历史" name="history">
          <el-table :data="history" border stripe size="small" style="width:100%">
            <el-table-column prop="queryName" label="名称" width="180" />
            <el-table-column prop="resultCount" label="命中" width="100" />
            <el-table-column prop="elapsedMs" label="耗时(ms)" width="100" />
            <el-table-column prop="createdBy" label="操作人" width="120" />
            <el-table-column prop="createTime" label="时间" width="160" />
            <el-table-column label="操作" width="160">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="replay(row)">回放</el-button>
                <el-button link type="danger" size="small" @click="removeHistory(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>
      </el-tabs>

      <div class="action-bar">
        <el-input v-model="queryName" placeholder="检索名称" style="width:200px" />
        <el-button icon="Star" @click="saveQuery">保存条件</el-button>
        <el-button type="success" icon="Download" :loading="exporting" @click="exportCsv">导出 CSV 取证</el-button>
      </div>
    </div>

    <!-- 原文详情 -->
    <el-dialog v-model="rawVisible" title="日志原文与范式化维度" width="860px" top="5vh">
      <el-descriptions v-if="rawRow" :column="3" border size="small" style="margin-bottom:12px">
        <el-descriptions-item label="事件ID">{{ rawRow.eventId }}</el-descriptions-item>
        <el-descriptions-item label="时间">{{ rawRow.logTime }}</el-descriptions-item>
        <el-descriptions-item label="解析器">{{ rawRow.parserName }}</el-descriptions-item>
        <el-descriptions-item label="厂商/产品">{{ rawRow.vendor }} / {{ rawRow.product }}</el-descriptions-item>
        <el-descriptions-item label="源 → 目的">{{ rawRow.sourceIp }} → {{ rawRow.destIp }}</el-descriptions-item>
        <el-descriptions-item label="账号/主机">{{ rawRow.userName }} / {{ rawRow.hostName }}</el-descriptions-item>
        <el-descriptions-item label="水印">{{ rawRow.watermark }}</el-descriptions-item>
        <el-descriptions-item label="风险分">{{ rawRow.riskScore }}</el-descriptions-item>
        <el-descriptions-item label="解析状态">{{ rawRow.parseStatus }}</el-descriptions-item>
      </el-descriptions>
      <div class="raw-title">日志原文（完整保留）</div>
      <pre class="raw-box">{{ rawRow?.rawMessage }}</pre>
      <div class="raw-title">范式化扩展维度</div>
      <el-scrollbar max-height="280px">
        <pre class="raw-box">{{ pretty(rawRow?.extraJson) }}</pre>
      </el-scrollbar>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { forensicApi, normalizerApi } from '@/api'

const query = reactive({ keyword: '', sourceIp: '', destIp: '', userName: '', hostName: '',
  eventCategory: '', eventName: '', logType: '', threatLevel: null, minRisk: null })
const timeRange = ref([])
const shortcuts = [
  { text: '最近1小时', value: () => [new Date(Date.now() - 3600e3), new Date()] },
  { text: '最近24小时', value: () => [new Date(Date.now() - 86400e3), new Date()] },
  { text: '最近7天', value: () => [new Date(Date.now() - 7 * 86400e3), new Date()] }
]
const conds = ref([])
const dimFields = ref([])
const rows = ref([])
const total = ref(0)
const elapsedMs = ref(0)
const page = ref(1)
const size = ref(20)
const loading = ref(false)
const exporting = ref(false)
const activeTab = ref('results')
const timelineRows = ref([])
const history = ref([])
const queryName = ref('')
const rawVisible = ref(false)
const rawRow = ref(null)
const levelText = (l) => ({ 5: '严重', 4: '高危', 3: '中危', 2: '低危', 1: '提示' }[l] || l)
const pretty = (s) => { try { return JSON.stringify(JSON.parse(s || '{}'), null, 2) } catch (e) { return s || '' } }

function buildQuery() {
  const q = { ...query }
  if (timeRange.value?.length === 2) {
    q.startTime = timeRange.value[0]
    q.endTime = timeRange.value[1]
  }
  const dims = conds.value.filter(c => c.field && c.value !== '' && c.value != null)
  if (dims.length) q.dimensions = dims.map(c => ({ field: c.field.trim(), op: c.op, value: c.value }))
  return q
}

function addCond() { conds.value.push({ field: '', op: 'eq', value: '' }) }

async function doSearch() {
  loading.value = true
  try {
    const { data } = await forensicApi.search(buildQuery(), page.value, size.value)
    if (data?.code === 200) {
      rows.value = data.data.list
      total.value = data.data.total
      elapsedMs.value = data.data.elapsedMs
    }
  } finally { loading.value = false }
}

async function showRaw(row) {
  const { data } = await forensicApi.raw(row.id)
  if (data?.code === 200) { rawRow.value = data.data; rawVisible.value = true }
}

async function loadTimeline() {
  const { data } = await forensicApi.timeline(buildQuery())
  if (data?.code === 200) timelineRows.value = data.data
}

async function loadHistory() {
  const { data } = await forensicApi.history({ page: 1, size: 50 })
  if (data?.code === 200) history.value = data.data.list
}

async function saveQuery() {
  const { data } = await forensicApi.saveHistory({ queryName: queryName.value || '未命名检索',
    query: buildQuery(), resultCount: total.value, elapsedMs: elapsedMs.value })
  if (data?.code === 200) { ElMessage.success('检索条件已保存'); loadHistory() }
}

function replay(row) {
  try {
    const q = JSON.parse(row.queryJson || '{}')
    Object.assign(query, { keyword: '', sourceIp: '', destIp: '', userName: '', hostName: '',
      eventCategory: '', eventName: '', logType: '', threatLevel: null, minRisk: null }, q)
    conds.value = (q.dimensions || []).map(c => ({ field: c.field, op: c.op || 'eq', value: c.value }))
    timeRange.value = q.startTime && q.endTime ? [q.startTime, q.endTime] : []
    activeTab.value = 'results'
    page.value = 1
    doSearch()
  } catch (e) { ElMessage.error('检索条件格式异常') }
}

async function removeHistory(row) {
  try { await ElMessageBox.confirm(`删除检索记录「${row.queryName}」？`, '提示', { type: 'warning' }) } catch (e) { return }
  const { data } = await forensicApi.removeHistory(row.id)
  if (data?.code === 200) { ElMessage.success('已删除'); loadHistory() }
}

async function exportCsv() {
  exporting.value = true
  try {
    const res = await forensicApi.export({ query: buildQuery(), limit: 10000 })
    const blob = res.data instanceof Blob ? res.data : new Blob([res.data])
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `forensic-evidence-${Date.now()}.csv`
    a.click()
    URL.revokeObjectURL(url)
    ElMessage.success('取证 CSV 已导出（最多10000条）')
  } finally { exporting.value = false }
}

async function loadDimFields() {
  try {
    const { data } = await normalizerApi.dimensions()
    if (data?.code === 200) {
      dimFields.value = (data.data.dimensions || []).map(d => d.name)
      if (!dimFields.value.length) dimFields.value = ['source.ip', 'destination.ip', 'user.name', 'host.name', 'event.category']
    }
  } catch (e) {
    dimFields.value = ['source.ip', 'destination.ip', 'user.name', 'host.name', 'event.category']
  }
}

onMounted(() => { loadDimFields(); doSearch(); loadHistory() })
</script>

<style scoped>
.dim-builder { padding: 4px 4px 12px; border-bottom: 1px solid var(--el-border-color-lighter); margin-bottom: 12px; }
.dim-head { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; flex-wrap: wrap; }
.dim-hint { font-size: 12px; color: var(--el-text-color-secondary); }
.cond-row { display: flex; gap: 8px; margin-bottom: 8px; flex-wrap: wrap; }
.action-bar { display: flex; gap: 10px; margin-top: 14px; flex-wrap: wrap; }
.raw-title { font-size: 13px; font-weight: 600; margin: 10px 0 6px; }
.raw-box { white-space: pre-wrap; word-break: break-all; background: var(--el-fill-color-lighter);
  color: var(--el-text-color-regular); border-radius: 6px; padding: 12px; font-size: 12px;
  line-height: 1.6; max-height: 300px; overflow: auto; margin: 0; font-family: Consolas, Monaco, monospace; }
.timeline-msg { font-size: 12px; color: var(--el-text-color-secondary); word-break: break-all; }
</style>
