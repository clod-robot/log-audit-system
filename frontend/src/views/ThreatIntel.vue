<template>
  <div class="page-container threat-intel-page">
    <div class="page-head">
      <div>
        <h2>威胁情报</h2>
        <p class="page-sub">IOC 指标库 · 情报源拉取 · 命中取证 · ATT&amp;CK 覆盖度。匹配与情报拉取默认关闭，需显式开启并放通出站白名单。</p>
      </div>
      <div class="head-actions">
        <el-button :icon="Refresh" :loading="loading" @click="loadAll">刷新</el-button>
        <el-button type="primary" :icon="RefreshRight" :loading="refreshing" @click="doRefresh">重建匹配缓存</el-button>
      </div>
    </div>

    <el-alert v-if="overview.loaded && !overview.enabled" type="warning" :closable="false" show-icon class="tip"
      title="IOC 匹配当前为关闭状态"
      description="后端设置 AUDIT_THREAT_INTEL_ENABLED=true 开启；开启前请确认情报源域名已在出站白名单中放通。关闭时不会进行任何匹配与提权。" />

    <div class="cards">
      <div class="card"><div class="card-label">缓存 IOC</div><div class="card-value">{{ overview.cachedIocs ?? 0 }}</div><div class="card-sub">内存匹配引擎</div></div>
      <div class="card"><div class="card-label">命中总数</div><div class="card-value">{{ overview.total ?? 0 }}</div><div class="card-sub">含被去重抑制</div></div>
      <div class="card"><div class="card-label">提权告警</div><div class="card-value">{{ overview.alerted ?? 0 }}</div><div class="card-sub">已生成告警</div></div>
      <div class="card"><div class="card-label">去重抑制</div><div class="card-value">{{ overview.deduped ?? 0 }}</div><div class="card-sub">窗口内不重复告警</div></div>
    </div>

    <el-tabs v-model="activeTab" class="ti-tabs">
      <!-- IOC 指标库 -->
      <el-tab-pane label="IOC 指标库" name="iocs">
        <div class="toolbar">
          <el-input v-model="iocQuery.keyword" placeholder="指标值 / 描述" clearable style="width: 220px" @keyup.enter="loadIocs" />
          <el-select v-model="iocQuery.iocType" placeholder="类型" clearable style="width: 130px">
            <el-option v-for="t in IOC_TYPES" :key="t" :label="t" :value="t" />
          </el-select>
          <el-select v-model="iocQuery.source" placeholder="来源" clearable style="width: 160px">
            <el-option v-for="s in SOURCES" :key="s" :label="s" :value="s" />
          </el-select>
          <el-button type="primary" :icon="Search" @click="loadIocs">查询</el-button>
          <div class="spacer" />
          <el-button :icon="Upload" @click="importVisible = true">批量导入</el-button>
          <el-button type="primary" :icon="Plus" @click="openAddIoc">新增 IOC</el-button>
        </div>
        <el-table :data="iocs" v-loading="iocLoading" size="small" border stripe max-height="520">
          <el-table-column prop="iocType" label="类型" width="90" />
          <el-table-column prop="iocValue" label="指标值" min-width="220" show-overflow-tooltip />
          <el-table-column prop="confidence" label="置信度" width="90" align="center" />
          <el-table-column prop="severity" label="严重度" width="90" align="center" />
          <el-table-column prop="source" label="来源" width="140" show-overflow-tooltip />
          <el-table-column prop="attackTactic" label="ATT&CK战术" width="160" show-overflow-tooltip />
          <el-table-column prop="hitCount" label="命中" width="80" align="center" />
          <el-table-column label="状态" width="80" align="center">
            <template #default="scope"><el-tag :type="scope.row.enabled === 1 ? 'success' : 'info'" size="small">{{ scope.row.enabled === 1 ? '启用' : '停用' }}</el-tag></template>
          </el-table-column>
          <el-table-column label="操作" width="80" align="center" fixed="right">
            <template #default="scope"><el-button link type="danger" @click="removeIoc(scope.row)">删除</el-button></template>
          </el-table-column>
        </el-table>
        <el-pagination class="pager" background layout="total, sizes, prev, pager, next" :total="iocTotal"
          v-model:current-page="iocQuery.page" v-model:page-size="iocQuery.size" :page-sizes="[20, 50, 100]" @change="loadIocs" />
      </el-tab-pane>

      <!-- 情报源 -->
      <el-tab-pane label="情报源" name="feeds">
        <el-alert type="info" :closable="false" show-icon class="tip"
          title="默认全部关闭。启用前需在 egress 白名单放通对应域名，否则拉取会因安全出站校验失败。"
          description="abuse.ch / MITRE / CISA 均为免 key 公开源；OTX 等需在鉴权头填 key。" />
        <el-table :data="feeds" v-loading="feedLoading" size="small" border stripe>
          <el-table-column prop="feedCode" label="编码" width="120" />
          <el-table-column prop="feedName" label="名称" min-width="180" show-overflow-tooltip />
          <el-table-column prop="feedFormat" label="格式" width="80" align="center" />
          <el-table-column prop="iocType" label="IOC类型" width="100" align="center" />
          <el-table-column prop="feedUrl" label="地址" min-width="240" show-overflow-tooltip />
          <el-table-column label="启用" width="80" align="center">
            <template #default="scope">
              <el-switch :model-value="scope.row.enabled === 1" @change="v => toggleFeed(scope.row, v)" />
            </template>
          </el-table-column>
          <el-table-column label="最近拉取" width="150" show-overflow-tooltip>
            <template #default="scope">
              <el-tag v-if="scope.row.lastStatus" :type="feedStatusType(scope.row.lastStatus)" size="small">{{ scope.row.lastStatus }}</el-tag>
              <span v-else>-</span>
              <span v-if="scope.row.lastCount != null" class="muted"> {{ scope.row.lastCount }} 条</span>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="90" align="center" fixed="right">
            <template #default="scope">
              <el-button link type="primary" :loading="pulling === scope.row.feedCode" @click="doPull(scope.row)">拉取</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <!-- 命中记录 -->
      <el-tab-pane label="命中记录" name="hits">
        <div class="toolbar">
          <el-input v-model="hitQuery.keyword" placeholder="指标值 / 来源IP / 账号" clearable style="width: 260px" @keyup.enter="loadHits" />
          <el-button type="primary" :icon="Search" @click="loadHits">查询</el-button>
        </div>
        <el-table :data="hits" v-loading="hitLoading" size="small" border stripe max-height="520">
          <el-table-column prop="iocType" label="类型" width="80" />
          <el-table-column prop="iocValue" label="命中值" min-width="180" show-overflow-tooltip />
          <el-table-column prop="sourceIp" label="来源IP" width="140" />
          <el-table-column prop="destIp" label="目的IP" width="140" />
          <el-table-column prop="userName" label="账号" width="110" />
          <el-table-column prop="riskScore" label="风险分" width="80" align="center" />
          <el-table-column label="结果" width="120" align="center">
            <template #default="scope">
              <el-tag v-if="scope.row.dedup === 1" type="info" size="small">去重抑制</el-tag>
              <el-tag v-else-if="scope.row.alertId" type="danger" size="small">已提权</el-tag>
              <el-tag v-else type="warning" size="small">未达阈值</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="eventTime" label="事件时间" width="170" />
        </el-table>
        <el-pagination class="pager" background layout="total, sizes, prev, pager, next" :total="hitTotal"
          v-model:current-page="hitQuery.page" v-model:page-size="hitQuery.size" :page-sizes="[20, 50, 100]" @change="loadHits" />
      </el-tab-pane>

      <!-- ATT&CK 覆盖度 -->
      <el-tab-pane label="ATT&CK 覆盖度" name="attack">
        <div class="panel-title">MITRE ATT&amp;CK 战术覆盖（由规则与 IOC 聚合）</div>
        <p class="panel-desc">覆盖度反映当前规则库与情报库对 14 类战术的覆盖情况，列数越多覆盖越广。</p>
        <div class="attack-grid">
          <div v-for="t in coverage" :key="t.tactic" class="attack-item" :class="{ covered: t.covered }">
            <div class="attack-name">{{ t.name }}</div>
            <div class="attack-code mono">{{ t.tactic }}</div>
            <div class="attack-count">规则 {{ t.ruleCount ?? 0 }} · IOC {{ t.iocCount ?? 0 }}</div>
            <el-tag :type="t.covered ? 'success' : 'info'" size="small">{{ t.covered ? '已覆盖' : '未覆盖' }}</el-tag>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>

    <!-- 导入对话框 -->
    <el-dialog v-model="importVisible" title="批量导入 IOC" width="560px">
      <el-form :model="importForm" label-width="90px">
        <el-form-item label="格式">
          <el-select v-model="importForm.format" style="width: 100%">
            <el-option label="纯文本黑名单（每行一个）" value="text" />
            <el-option label="CSV（首列为指标）" value="csv" />
            <el-option label="JSON（OTX/STIX/通用）" value="json" />
          </el-select>
        </el-form-item>
        <el-form-item label="默认类型"><el-input v-model="importForm.iocType" placeholder="留空自动识别：ip/domain/url/md5/sha256" /></el-form-item>
        <el-form-item label="来源"><el-input v-model="importForm.source" placeholder="如 manual / abuse.ch/urlhaus" /></el-form-item>
        <el-form-item label="ATT&CK战术">
          <el-select v-model="importForm.attackTactic" clearable placeholder="可选" style="width: 100%">
            <el-option v-for="t in tactics" :key="t.tactic" :label="`${t.name} (${t.tactic})`" :value="t.tactic" />
          </el-select>
        </el-form-item>
        <el-form-item label="内容">
          <el-input v-model="importForm.content" type="textarea" :rows="8" placeholder="粘贴 IOC 列表或 JSON，最大 10MB" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="importVisible = false">取消</el-button>
        <el-button type="primary" :loading="importing" @click="doImport">导入</el-button>
      </template>
    </el-dialog>

    <!-- 新增 IOC 对话框 -->
    <el-dialog v-model="addVisible" title="新增 IOC" width="480px">
      <el-form :model="addForm" label-width="90px">
        <el-form-item label="类型">
          <el-select v-model="addForm.iocType" style="width: 100%">
            <el-option v-for="t in IOC_TYPES" :key="t" :label="t" :value="t" />
          </el-select>
        </el-form-item>
        <el-form-item label="指标值"><el-input v-model="addForm.iocValue" placeholder="如 1.2.3.4 / evil.example.com" /></el-form-item>
        <el-form-item label="置信度"><el-input-number v-model="addForm.confidence" :min="0" :max="100" /></el-form-item>
        <el-form-item label="严重度"><el-input-number v-model="addForm.severity" :min="1" :max="5" /></el-form-item>
        <el-form-item label="来源"><el-input v-model="addForm.source" placeholder="manual" /></el-form-item>
        <el-form-item label="ATT&CK战术">
          <el-select v-model="addForm.attackTactic" clearable placeholder="可选" style="width: 100%">
            <el-option v-for="t in tactics" :key="t.tactic" :label="`${t.name} (${t.tactic})`" :value="t.tactic" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="addVisible = false">取消</el-button>
        <el-button type="primary" @click="doAddIoc">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, RefreshRight, Search, Upload, Plus } from '@element-plus/icons-vue'
import { threatIntelApi } from '@/api'

const IOC_TYPES = ['ip', 'domain', 'url', 'md5', 'sha256']
const SOURCES = ['manual', 'abuse.ch/urlhaus', 'abuse.ch/feodo', 'abuse.ch/sslbl', 'cisa_kev', 'otx', 'urlhaus', 'feodo', 'sslbl']

const activeTab = ref('iocs')
const loading = ref(false)
const refreshing = ref(false)
const overview = reactive({ loaded: false, enabled: false })
const coverage = ref([])
const tactics = ref([])
const feeds = ref([])
const feedLoading = ref(false)
const pulling = ref('')

const iocs = ref([])
const iocTotal = ref(0)
const iocLoading = ref(false)
const iocQuery = reactive({ page: 1, size: 20, keyword: '', iocType: '', source: '' })

const hits = ref([])
const hitTotal = ref(0)
const hitLoading = ref(false)
const hitQuery = reactive({ page: 1, size: 20, keyword: '' })

const importVisible = ref(false)
const importing = ref(false)
const importForm = reactive({ format: 'text', iocType: '', source: 'manual', attackTactic: '', content: '' })
const addVisible = ref(false)
const addForm = reactive({ iocType: 'ip', iocValue: '', confidence: 80, severity: 4, source: 'manual', attackTactic: '' })

function feedStatusType(s) { return s === 'OK' ? 'success' : (s === 'FAILED' ? 'danger' : 'info') }

async function loadOverview() {
  try {
    const res = await threatIntelApi.overview()
    const d = res.data || {}
    Object.assign(overview, d, { loaded: true })
    coverage.value = d.attackCoverage || []
  } catch (e) { overview.loaded = true }
}
async function loadTactics() {
  try { const res = await threatIntelApi.tactics(); tactics.value = res.data || [] } catch (e) {}
}
async function loadIocs() {
  iocLoading.value = true
  try {
    const res = await threatIntelApi.iocs({ ...iocQuery })
    iocs.value = res.data?.records || []
    iocTotal.value = res.data?.total || 0
  } catch (e) {} finally { iocLoading.value = false }
}
async function loadFeeds() {
  feedLoading.value = true
  try { const res = await threatIntelApi.feeds(); feeds.value = res.data || [] } catch (e) {} finally { feedLoading.value = false }
}
async function loadHits() {
  hitLoading.value = true
  try {
    const res = await threatIntelApi.hits({ ...hitQuery })
    hits.value = res.data?.records || []
    hitTotal.value = res.data?.total || 0
  } catch (e) {} finally { hitLoading.value = false }
}
function loadAll() {
  loading.value = true
  Promise.all([loadOverview(), loadIocs(), loadFeeds(), loadHits()]).finally(() => { loading.value = false })
}

async function doRefresh() {
  refreshing.value = true
  try { const res = await threatIntelApi.refresh(); ElMessage.success(`缓存已重建：${res.data?.loaded ?? 0} 条 IOC`); await loadOverview(); await loadIocs() }
  catch (e) {} finally { refreshing.value = false }
}
async function doPull(row) {
  pulling.value = row.feedCode
  try { const res = await threatIntelApi.pullFeed(row.feedCode); ElMessage.success(`拉取完成：导入 ${res.data?.imported ?? 0} 条`); await loadFeeds(); await loadOverview(); await loadIocs() }
  catch (e) {} finally { pulling.value = '' }
}
async function toggleFeed(row, val) {
  try { await threatIntelApi.toggleFeed(row.id, val ? 1 : 0); ElMessage.success('已更新'); await loadFeeds() }
  catch (e) { await loadFeeds() }
}
async function removeIoc(row) {
  try {
    await ElMessageBox.confirm(`确认删除 IOC「${row.iocValue}」？`, '提示', { type: 'warning' })
    await threatIntelApi.deleteIoc(row.id); ElMessage.success('已删除'); await loadIocs(); await doRefresh()
  } catch (e) {}
}
function openAddIoc() {
  Object.assign(addForm, { iocType: 'ip', iocValue: '', confidence: 80, severity: 4, source: 'manual', attackTactic: '' })
  addVisible.value = true
}
async function doAddIoc() {
  if (!addForm.iocValue) { ElMessage.warning('请填写指标值'); return }
  try {
    await threatIntelApi.addIoc({ ...addForm }); ElMessage.success('已新增'); addVisible.value = false; await loadIocs(); await doRefresh()
  } catch (e) {}
}
async function doImport() {
  if (!importForm.content) { ElMessage.warning('请填写导入内容'); return }
  importing.value = true
  try {
    const res = await threatIntelApi.importIocs({ ...importForm })
    ElMessage.success(`导入完成：${res.data?.saved ?? 0} 条`)
    importVisible.value = false; importForm.content = ''
    await loadIocs(); await loadOverview()
  } catch (e) {} finally { importing.value = false }
}

onMounted(() => { loadAll(); loadTactics() })
</script>

<style scoped>
.threat-intel-page { padding: 16px; }
.page-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; margin-bottom: 14px; }
.page-head h2 { margin: 0 0 6px; font-size: 18px; font-weight: 600; }
.page-sub { margin: 0; font-size: 13px; color: #909399; }
.head-actions { display: flex; gap: 8px; }
.tip { margin-bottom: 14px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 14px; }
.card { background: #fff; border: 1px solid #ebeef5; border-radius: 6px; padding: 14px 16px; }
.card-label { font-size: 12px; color: #909399; margin-bottom: 8px; }
.card-value { font-size: 20px; font-weight: 600; color: #303133; margin-bottom: 8px; }
.card-sub { font-size: 12px; color: #909399; }
.ti-tabs :deep(.el-tabs__content) { padding-top: 4px; }
.toolbar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 12px; }
.spacer { flex: 1; }
.pager { margin-top: 12px; justify-content: flex-end; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.muted { color: #909399; font-size: 12px; }
.panel-title { font-size: 14px; font-weight: 600; color: #303133; margin-bottom: 8px; }
.panel-desc { font-size: 13px; color: #606266; margin: 0 0 14px; }
.attack-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(190px, 1fr)); gap: 12px; }
.attack-item { background: #fafafa; border: 1px solid #ebeef5; border-radius: 6px; padding: 12px; }
.attack-item.covered { background: #f0f9eb; border-color: #c2e7b0; }
.attack-name { font-size: 14px; font-weight: 600; color: #303133; margin-bottom: 4px; }
.attack-code { font-size: 11px; color: #909399; margin-bottom: 8px; }
.attack-count { font-size: 12px; color: #606266; margin-bottom: 8px; }
</style>
