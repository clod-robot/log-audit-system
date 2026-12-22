<template>
  <div class="page-container">
    <!-- 检索栏 -->
    <div class="search-bar">
      <el-form :inline="true" :model="query" class="search-form">
        <el-form-item label="关键词">
          <el-input v-model="query.keyword" placeholder="全文/账号/IP/事件" clearable
                    prefix-icon="Search" style="width:220px" @keyup.enter="doSearch" />
        </el-form-item>
        <el-form-item label="日志类型">
          <el-select v-model="query.logType" placeholder="全部" clearable style="width:130px">
            <el-option v-for="t in logTypes" :key="t" :label="t" :value="t" />
          </el-select>
        </el-form-item>
        <el-form-item label="威胁等级">
          <el-select v-model="query.threatLevel" placeholder="全部" clearable style="width:120px">
            <el-option v-for="l in levels" :key="l.v" :label="l.label" :value="l.v" />
          </el-select>
        </el-form-item>
        <el-form-item label="源IP">
          <el-input v-model="query.sourceIp" placeholder="源IP" clearable style="width:150px" />
        </el-form-item>
        <el-form-item>
          <template #label>
            <span>时间范围
              <el-tooltip effect="dark" placement="top"
                content="按「设备时间」（设备发送日志中携带的原始时间）过滤，非本平台落库时间">
                <el-icon class="time-hint-icon"><QuestionFilled /></el-icon>
              </el-tooltip>
            </span>
          </template>
          <el-date-picker v-model="dateRange" type="datetimerange" range-separator="至"
                          start-placeholder="开始" end-placeholder="结束" size="default"
                          style="width:300px" />
        </el-form-item>
        <el-form-item label="检索模式">
          <el-radio-group v-model="mode">
            <el-radio-button label="struct">结构化</el-radio-button>
            <el-radio-button label="pipe">管道模式</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" icon="Search" @click="doSearch">检索</el-button>
          <el-button icon="Refresh" @click="resetSearch">重置</el-button>
          <el-button icon="Download" @click="exportLogs">导出</el-button>
        </el-form-item>
      </el-form>
    </div>

    <!-- R5 管道模式 -->
    <div v-if="mode === 'pipe'" class="pipe-bar">
      <el-input v-model="pipeExpr" type="textarea" :rows="2" spellcheck="false"
                placeholder="search threatLevel>=4 | where sourceIp=203.0.113.77 | stats count by sourceIp | sort count desc | head 10" />
      <div class="pipe-actions">
        <el-button type="primary" :loading="pipeLoading" @click="runPipe">执行管道</el-button>
        <el-button @click="savePipe">保存为检索</el-button>
        <el-button link type="primary" @click="$router.push('/saved-searches')">保存的检索 / 定时检索 →</el-button>
      </div>
    </div>
    <div v-if="mode === 'pipe'" class="pipe-result">
      <div class="result-info">
        <span>引擎 <b>{{ pipeEngine || '-' }}</b></span>
        <span>模式 <b>{{ pipeMode || '-' }}</b></span>
        <span>返回 <b>{{ pipeRows.length }}</b> 行</span>
        <span>耗时 <b>{{ pipeElapsed }}</b> ms</span>
        <el-tag v-if="pipeTruncated" type="warning" size="small" effect="plain">结果可能被上限截断</el-tag>
      </div>
      <el-table :data="pipeRows" border stripe size="small" v-loading="pipeLoading" style="width:100%">
        <el-table-column v-for="col in pipeColumns" :key="col" :prop="col" :label="col" show-overflow-tooltip />
      </el-table>
    </div>

    <!-- 结果统计条 -->
    <div class="result-info" :class="{ 'hidden-pane': mode === 'pipe' }">
      <span>共检索到 <b>{{ total }}</b> 条日志</span>
      <span>耗时 <b>{{ searchTime }}</b> ms</span>
      <el-tag type="success" size="small" effect="plain">结构化条件检索</el-tag>
    </div>

    <!-- 数据表格 -->
    <div class="table-card" :class="{ 'hidden-pane': mode === 'pipe' }">
      <el-table :data="tableData" border stripe v-loading="loading" size="small" style="width:100%"
                row-key="id">
        <el-table-column type="expand">
          <template #default="{ row }">
            <div class="detail-wrap">
              <!-- 概要徽标 -->
              <div class="detail-badges">
                <el-tag :class="'tag-level-' + row.threatLevel" size="default" effect="dark">
                  {{ levelText(row.threatLevel) }}
                </el-tag>
                <el-tag size="default" :type="row.threatLevel >= 4 ? 'danger' : 'info'" effect="plain">
                  风险分 {{ row.riskScore ?? 0 }}
                </el-tag>
                <el-tag v-if="row.eventCategory" size="default" type="warning" effect="plain">
                  {{ row.eventCategory }}
                </el-tag>
                <el-tag size="default" :type="parseTagType(row.parseStatus)" effect="plain">
                  {{ parseText(row.parseStatus) }} · {{ row.parserName || '-' }}
                </el-tag>
                <el-tag v-if="row.vendor" size="default" type="info" effect="plain">{{ row.vendor }}</el-tag>
              </div>

              <el-row :gutter="14">
                <!-- 左：结构化字段 -->
                <el-col :xs="24" :md="14">
                  <div class="detail-section">
                    <div class="section-title">基础信息</div>
                    <el-descriptions :column="2" border size="small">
                      <el-descriptions-item label="事件ID" :span="2">
                        <span class="mono">{{ row.eventId }}</span>
                      </el-descriptions-item>
                      <el-descriptions-item label="事件名称">{{ row.eventName || '-' }}</el-descriptions-item>
                      <el-descriptions-item label="事件分类">{{ row.eventCategory || '-' }}</el-descriptions-item>
                      <el-descriptions-item label="厂商/产品">{{ row.vendor || '-' }} / {{ row.product || '-' }}</el-descriptions-item>
                      <el-descriptions-item label="主机">{{ row.hostName || '-' }}</el-descriptions-item>
                      <el-descriptions-item label="账号">{{ row.userName || '-' }}</el-descriptions-item>
                      <el-descriptions-item label="日志类型">{{ row.logType || '-' }}</el-descriptions-item>
                      <el-descriptions-item label="设备时间" :span="2">
                        {{ timeCell(row) }}
                        <span class="time-semantics">（设备发送日志中携带的原始时间，取自设备本地时钟）</span>
                      </el-descriptions-item>
                      <el-descriptions-item label="落库时间" :span="2">
                        {{ dbTimeCell(row) }}
                        <span class="time-semantics">（本平台服务器接收到该日志并写入数据库的时间）</span>
                      </el-descriptions-item>
                      <el-descriptions-item label="重复次数">
                        <el-tag v-if="(row.repeatCount || 1) > 1" size="small" type="warning" effect="plain">
                          ×{{ row.repeatCount }}
                        </el-tag>
                        <span v-else>1</span>
                      </el-descriptions-item>
                      <el-descriptions-item label="最近出现">{{ lastCell(row) }}</el-descriptions-item>
                      <el-descriptions-item label="关联规则">{{ row.ruleName || '无' }}</el-descriptions-item>
                    </el-descriptions>
                  </div>

                  <div class="detail-section">
                    <div class="section-title">网络信息</div>
                    <el-descriptions :column="2" border size="small">
                      <el-descriptions-item label="源地址" :span="2">
                        <span class="mono">{{ row.sourceIp || '-' }}<template v-if="row.sourcePort">:{{ row.sourcePort }}</template></span>
                        <span v-if="row.geoCountry" class="geo">🌐 {{ row.geoCountry }}{{ row.geoCity ? ' ' + row.geoCity : '' }}</span>
                      </el-descriptions-item>
                      <el-descriptions-item label="目的地址" :span="2">
                        <span class="mono">{{ row.destIp || '-' }}<template v-if="row.destPort">:{{ row.destPort }}</template></span>
                      </el-descriptions-item>
                      <el-descriptions-item label="协议">{{ row.protocol || '-' }}</el-descriptions-item>
                    </el-descriptions>
                  </div>

                  <div class="detail-section">
                    <div class="section-title">安全评估</div>
                    <div class="risk-block">
                      <div class="risk-row">
                        <span class="risk-label">威胁等级</span>
                        <el-rate :model-value="row.threatLevel" disabled :max="5"
                                 :colors="['#67c23a','#e6a23c','#f56c6c']" size="small" />
                      </div>
                      <div class="risk-row">
                        <span class="risk-label">风险分值</span>
                        <el-progress :percentage="clampRisk(row.riskScore)"
                                     :color="riskColor(row.riskScore)" :stroke-width="10" style="flex:1" />
                        <span class="risk-num">{{ row.riskScore ?? 0 }}/100</span>
                      </div>
                      <div class="risk-row">
                        <span class="risk-label">威胁情报</span>
                        <span class="ti-hint">基于规则引擎与行为基线评估；等级越高需优先处置</span>
                      </div>
                    </div>
                  </div>

                  <div class="detail-section">
                    <div class="section-title">解析信息</div>
                    <el-descriptions :column="2" border size="small">
                      <el-descriptions-item label="解析状态">
                        <el-tag :type="parseTagType(row.parseStatus)" size="small" effect="plain">
                          {{ parseText(row.parseStatus) }}
                        </el-tag>
                      </el-descriptions-item>
                      <el-descriptions-item label="解析器">{{ row.parserName || '-' }}</el-descriptions-item>
                      <el-descriptions-item label="数据水印" :span="2">
                        <span class="mono wm">{{ row.watermark || '无（已识别格式）' }}</span>
                      </el-descriptions-item>
                    </el-descriptions>
                  </div>
                </el-col>

                <!-- 右：扩展维度 + 原始日志 -->
                <el-col :xs="24" :md="10">
                  <div class="detail-section">
                    <div class="section-title">扩展维度（{{ dimEntries(row).length }}）</div>
                    <el-table v-if="dimEntries(row).length" :data="dimEntries(row)" border size="small"
                              max-height="260" class="dim-table">
                      <el-table-column prop="k" label="维度" width="150" show-overflow-tooltip />
                      <el-table-column prop="v" label="值" show-overflow-tooltip>
                        <template #default="{ row: d }"><span class="mono">{{ d.v }}</span></template>
                      </el-table-column>
                    </el-table>
                    <div v-else class="empty-dim">该日志暂无扩展维度（原始格式未识别出结构化字段）</div>
                  </div>

                  <div class="detail-section">
                    <div class="section-title raw-title">
                      原始日志
                      <el-button size="small" text type="primary" icon="CopyDocument" @click="copyRaw(row)">复制</el-button>
                    </div>
                    <pre class="raw-block">{{ row.rawMessage || row.message || '-' }}</pre>
                  </div>
                </el-col>
              </el-row>
            </div>
          </template>
        </el-table-column>
        <el-table-column prop="logTime" width="165" sortable :formatter="timeCell">
          <template #header>
            <span>设备时间
              <el-tooltip effect="dark" placement="top"
                content="设备时间 = 设备发送日志中携带的原始时间（设备本地时钟）；解析失败时回退为服务器接收到的时间">
                <el-icon class="time-hint-icon"><QuestionFilled /></el-icon>
              </el-tooltip>
            </span>
          </template>
        </el-table-column>
        <el-table-column prop="threatLevel" label="等级" width="80" align="center">
          <template #default="{ row }">
            <el-tag :class="'tag-level-' + row.threatLevel" size="small" effect="dark">
              {{ levelText(row.threatLevel) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="repeatCount" label="重复" width="78" align="center">
          <template #default="{ row }">
            <el-tooltip v-if="(row.repeatCount || 1) > 1" effect="dark" placement="top"
                        :content="'同结构日志聚合 ' + row.repeatCount + ' 条，最近出现 ' + lastCell(row)">
              <el-tag type="warning" size="small" effect="plain">×{{ row.repeatCount }}</el-tag>
            </el-tooltip>
            <span v-else class="repeat-none">1</span>
          </template>
        </el-table-column>
        <el-table-column prop="eventName" label="事件名称" width="130" show-overflow-tooltip />
        <el-table-column prop="eventCategory" label="分类" width="95" align="center">
          <template #default="{ row }">
            <el-tag v-if="row.eventCategory" size="small" type="warning" effect="plain">{{ row.eventCategory }}</el-tag>
            <span v-else>-</span>
          </template>
        </el-table-column>
        <el-table-column prop="logType" label="类型" width="90">
          <template #default="{ row }"><el-tag size="small" effect="plain">{{ row.logType || '-' }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="sourceIp" label="源IP" width="135" />
        <el-table-column prop="destIp" label="目的IP" width="135" />
        <el-table-column prop="userName" label="账号" width="95" show-overflow-tooltip />
        <el-table-column prop="hostName" label="主机" width="125" show-overflow-tooltip />
        <el-table-column label="解析" width="80" align="center">
          <template #default="{ row }">
            <el-tag :type="parseTagType(row.parseStatus)" size="small" effect="plain">{{ parseShort(row.parseStatus) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="rawMessage" label="日志摘要" min-width="240" show-overflow-tooltip />
      </el-table>

      <div class="pagination">
        <el-pagination
          v-model:current-page="page"
          v-model:page-size="size"
          :total="total"
          :page-sizes="[20, 50, 100, 200]"
          layout="total, sizes, prev, pager, next, jumper"
          @current-change="loadData"
          @size-change="loadData"
        />
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { logApi, pipeApi, savedSearchApi } from '@/api'

const logTypes = ['syslog', 'snmp_trap', 'file', 'agent', 'database', 'web']
const levels = [
  { v: 5, label: '严重(5级)' }, { v: 4, label: '高危(4级)' },
  { v: 3, label: '中危(3级)' }, { v: 2, label: '低危(2级)' }, { v: 1, label: '信息(1级)' }
]
const levelText = (l) => ({5:'严重',4:'高危',3:'中危',2:'低危',1:'信息'}[l] || '未知')
const parseText = (s) => ({ PARSED: '已解析', PARTIAL: '部分解析', UNRECOGNIZED: '未识别' }[s] || '未解析')
const parseShort = (s) => ({ PARSED: '已解析', PARTIAL: '部分', UNRECOGNIZED: '未识别' }[s] || '未解析')
const parseTagType = (s) => ({ PARSED: 'success', PARTIAL: 'warning', UNRECOGNIZED: 'info' }[s] || 'info')
const pad = (n) => String(n).padStart(2, '0')
const fmtDate = (d) => `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
const timeCell = (row) => {
  if (!row.logTime) return '-'
  return String(row.logTime).replace('T', ' ').slice(0, 19)
}
/** 落库时间 = 服务器接收入库时间（createTime）；与设备时间(logTime)区分 */
const dbTimeCell = (row) => {
  const t = row?.createTime || row?.created_at
  return t ? String(t).replace('T', ' ').slice(0, 19) : '-'
}
/** 重复日志最近一次出现时间 */
const lastCell = (row) => {
  const t = row?.lastTime || row?.logTime
  return t ? String(t).replace('T', ' ').slice(0, 19) : '-'
}
const clampRisk = (v) => Math.min(100, Math.max(0, Number(v ?? 0)))
const riskColor = (v) => (v >= 70 ? '#f56c6c' : v >= 40 ? '#e6a23c' : '#67c23a')

/** 解析 extra_json 为键值对列表（数组形态退化为单列，解析失败退化为键名） */
const dimEntries = (row) => {
  const extra = row?.extraJson
  if (!extra) return []
  const toEntry = (k, v) => ({ k, v: v === undefined || v === null ? '' : String(v) })
  try {
    const parsed = JSON.parse(extra)
    if (Array.isArray(parsed)) return parsed.flatMap((x, i) =>
      typeof x === 'object' && x !== null && !Array.isArray(x)
        ? Object.entries(x).map(([k, v]) => toEntry(k, v))
        : [toEntry(`#${i + 1}`, x)])
    if (parsed && typeof parsed === 'object') {
      return Object.entries(parsed).map(([k, v]) => toEntry(k, v))
    }
  } catch (e) {
    return String(extra).split(',').map(s => s.trim()).filter(Boolean).map(k => toEntry(k, ''))
  }
  return []
}

async function copyRaw(row) {
  const text = row.rawMessage || row.message || ''
  try {
    await navigator.clipboard.writeText(text)
    ElMessage.success('原始日志已复制')
  } catch (e) {
    ElMessage.warning('复制失败，请手动选择文本复制')
  }
}

const query = reactive({ keyword: '', logType: '', threatLevel: '', sourceIp: '' })
const dateRange = ref([])
const loading = ref(false)
const page = ref(1), size = ref(20)
const total = ref(0)
const tableData = ref([])
const searchTime = ref(0)

async function fetchLogs() {
  loading.value = true
  const t0 = performance.now()
  const payload = { ...query }
  if (dateRange.value && dateRange.value.length === 2) {
    payload.startTime = fmtDate(new Date(dateRange.value[0]))
    payload.endTime = fmtDate(new Date(dateRange.value[1]))
  }
  try {
    const res = await logApi.search(payload, page.value, size.value)
    const data = res?.data || {}
    tableData.value = data.list || []
    total.value = Number(data.total || 0)
    searchTime.value = Math.max(1, Math.round(performance.now() - t0))
  } catch (e) {
    tableData.value = []
    total.value = 0
  } finally {
    loading.value = false
  }
}

// ---- R5 类 SPL 管道模式 ----
const mode = ref('struct')
const pipeExpr = ref('search threatLevel>=4 | stats count by sourceIp | sort count desc | head 10')
const pipeRows = ref([])
const pipeColumns = ref([])
const pipeEngine = ref('')
const pipeMode = ref('')
const pipeElapsed = ref(0)
const pipeTruncated = ref(false)
const pipeLoading = ref(false)
const pipeBaseQuery = () => {
  const payload = { ...query }
  if (dateRange.value && dateRange.value.length === 2) {
    payload.startTime = fmtDate(new Date(dateRange.value[0]))
    payload.endTime = fmtDate(new Date(dateRange.value[1]))
  }
  return payload
}
async function runPipe() {
  if (!pipeExpr.value || !pipeExpr.value.trim()) { ElMessage.warning('请输入管道语句'); return }
  pipeLoading.value = true
  try {
    const res = await pipeApi.run(pipeExpr.value.trim(), pipeBaseQuery())
    const d = res?.data || {}
    pipeRows.value = d.rows || []
    const keys = new Set()
    pipeRows.value.forEach(r => Object.keys(r).forEach(k => keys.add(k)))
    pipeColumns.value = Array.from(keys)
    pipeEngine.value = d.engine || ''
    pipeMode.value = d.mode || ''
    pipeElapsed.value = d.elapsedMs || 0
    pipeTruncated.value = !!d.truncated
    if (!pipeRows.value.length) ElMessage.info('管道执行完成，未命中数据')
  } catch (e) {
    pipeRows.value = []
    pipeColumns.value = []
    ElMessage.error(e?.response?.data?.message || e?.message || '管道执行失败')
  } finally { pipeLoading.value = false }
}
async function savePipe() {
  if (!pipeExpr.value || !pipeExpr.value.trim()) { ElMessage.warning('请输入管道语句'); return }
  try {
    const { value } = await ElMessageBox.prompt('给保存的检索起个名字', '保存检索', {
      inputPlaceholder: '例如：高危源IP TOP10', inputValidator: v => v && v.trim() ? true : '名称不能为空'
    })
    await savedSearchApi.create({ name: value.trim(), pipe: pipeExpr.value.trim(), queryJson: JSON.stringify(pipeBaseQuery()) })
    ElMessage.success('已保存到「保存的检索」')
  } catch (e) { if (e && e !== 'cancel' && e?.message) ElMessage.error(e.message) }
}
function doSearch() {
  if (mode.value === 'pipe') { runPipe(); return }
  if (page.value !== 1) {
    page.value = 1 // 触发 pagination current-change -> loadData
  } else {
    fetchLogs()
  }
}
function resetSearch() {
  Object.assign(query, { keyword: '', logType: '', threatLevel: '', sourceIp: '' })
  dateRange.value = []
  doSearch()
}
function loadData() { fetchLogs() }

function exportLogs() {
  if (!tableData.value.length) {
    ElMessage.warning('当前没有可导出的数据')
    return
  }
  const header = ['设备时间', '落库时间', '威胁等级', '事件名称', '事件分类', '日志类型', '源IP', '目的IP', '账号', '主机', '厂商', '解析状态', '解析器', '原始日志']
  const rows = tableData.value.map(r => [
    timeCell(r), dbTimeCell(r), levelText(r.threatLevel), r.eventName, r.eventCategory, r.logType,
    r.sourceIp, r.destIp, r.userName, r.hostName, r.vendor,
    parseText(r.parseStatus), r.parserName,
    String(r.rawMessage || '').replace(/[\r\n]+/g, ' ')
  ])
  const csv = '\uFEFF' + [header, ...rows]
    .map(cols => cols.map(v => `"${String(v ?? '').replace(/"/g, '""')}"`).join(','))
    .join('\r\n')
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }))
  const a = document.createElement('a')
  a.href = url
  a.download = `audit-logs-${Date.now()}.csv`
  a.click()
  URL.revokeObjectURL(url)
  ElMessage.success(`已导出当前页 ${tableData.value.length} 条日志`)
}
onMounted(fetchLogs)
</script>

<style scoped>
.search-form { flex-wrap: wrap; gap: 4px; }
.hidden-pane { display: none; }
.pipe-bar { padding: 12px 16px; background: #fff; border-radius: 8px; margin-bottom: 12px; }
.pipe-actions { display: flex; gap: 10px; align-items: center; margin-top: 8px; }
.pipe-result { background: #fff; border-radius: 8px; padding: 4px 16px 16px; }
.result-info {
  display: flex; align-items: center; gap: 24px;
  font-size: 13px; color: #606266; margin-bottom: 12px; padding: 0 4px;
}
.result-info b { color: #1a56db; font-size: 15px; }
.detail-wrap { padding: 6px 10px; }
.detail-badges { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 10px; }
.detail-section { margin-bottom: 14px; }
.section-title {
  font-size: 13px; font-weight: 600; color: #303133;
  border-left: 3px solid #1a56db; padding-left: 8px; margin-bottom: 8px;
}
.raw-title { display: flex; align-items: center; justify-content: space-between; }
.mono { font-family: Consolas, Monaco, monospace; font-size: 12px; word-break: break-all; }
.mono.wm { color: #1a56db; }
.geo { margin-left: 8px; font-size: 12px; color: #606266; }
.risk-block { display: flex; flex-direction: column; gap: 8px; padding: 4px 2px; }
.risk-row { display: flex; align-items: center; gap: 12px; }
.risk-label { width: 70px; font-size: 12px; color: #606266; flex-shrink: 0; }
.risk-num { font-size: 12px; color: #606266; }
.ti-hint { font-size: 12px; color: #909399; }
.dim-table { border-radius: 4px; }
.raw-block {
  background: #f5f7fa; border: 1px solid #ebeef5; border-radius: 4px;
  padding: 8px 10px; font-family: Consolas, Monaco, monospace; font-size: 12px;
  color: #c7254e; word-break: break-all; white-space: pre-wrap;
  max-height: 200px; overflow-y: auto; margin: 0;
}
.empty-dim { color: #c0c4cc; font-size: 12px; padding: 6px 0; }
.time-hint-icon { vertical-align: -2px; font-size: 13px; color: #909399; cursor: help; }
.time-semantics { font-size: 12px; color: #909399; }
.pagination { display: flex; justify-content: flex-end; margin-top: 16px; }
@media (max-width: 767px) {
  .result-info { flex-wrap: wrap; gap: 8px 16px; font-size: 12px; }
  .detail-badges { gap: 6px; }
}
</style>
