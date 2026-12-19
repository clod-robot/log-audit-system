<template>
  <div class="page-container search-engine-page">
    <div class="page-head">
      <div>
        <h2>检索引擎</h2>
        <p class="page-sub">检索与写入统一走索引别名；切换分词器采用蓝绿重建 + 原子切别名，不停服务，切换前旧索引持续可用。</p>
      </div>
      <el-button :icon="Refresh" :loading="loading" @click="load">刷新状态</el-button>
    </div>

    <el-alert v-if="loaded && !isEs" type="info" :closable="false" show-icon class="tip"
      title="当前为精简版（MySQL 检索），未启用 Elasticsearch"
      description="需要全文检索时：后端设置 AUDIT_SEARCH_ENGINE=elasticsearch，用 infra/docker-compose.full.yml 启动 ES 后重启后端；索引与别名会自动初始化。" />

    <template v-if="isEs">
      <div class="cards">
        <div class="card">
          <div class="card-label">检索引擎</div>
          <div class="card-value">{{ es.engineName || status.engineName || 'elasticsearch' }}</div>
          <div class="card-sub">
            <el-tag :type="status.available ? 'success' : 'danger'" size="small">
              {{ status.available ? '可用' : '不可用' }}
            </el-tag>
          </div>
        </div>
        <div class="card">
          <div class="card-label">检索别名</div>
          <div class="card-value mono">{{ es.alias || status.index || '-' }}</div>
          <div class="card-sub">检索 / 写入统一入口</div>
        </div>
        <div class="card">
          <div class="card-label">当前物理索引</div>
          <div class="card-value mono small">{{ es.activeIndex || '尚未创建' }}</div>
          <div class="card-sub">
            <el-tag v-if="es.legacyLayout" size="small" type="warning">旧版布局（待迁移）</el-tag>
            <span v-else>当前分词器：{{ analyzerLabel(es.activeAnalyzer) }}</span>
          </div>
        </div>
        <div class="card">
          <div class="card-label">IK 插件</div>
          <div class="card-value">{{ es.ikInstalled ? '已安装' : '未安装' }}</div>
          <div class="card-sub">{{ es.ikInstalled ? '可使用 ik_smart / ik_max_word' : '仅可使用内置 ngram' }}</div>
        </div>
      </div>

      <el-alert v-if="es.legacyLayout" type="warning" :closable="false" show-icon class="tip"
        title="检测到旧版索引布局（具体索引与别名同名）"
        description="当前检索与写入仍可用。执行下方「重建并切换」会从 MySQL 全量回灌到新物理索引并迁移到别名架构；迁移切换瞬间有毫秒级窗口，仅发生一次。" />

      <div class="panel">
        <div class="panel-title">切换分词器（蓝绿重建）</div>
        <p class="panel-desc">
          分词器是索引级设置，Elasticsearch 不支持原地修改。提交后将：新建物理索引
          <span class="mono">{{ es.alias || status.index }}-{analyzer}-{时间戳}</span> → MySQL 全量回灌 → 追平增量 →
          原子切换别名 → 删除旧索引。全程异步，可按下方进度查看。
        </p>
        <el-radio-group v-model="selectedAnalyzer" class="analyzer-group">
          <el-radio v-for="a in es.analyzers || []" :key="a.value" :label="a.value"
            :disabled="!a.available || running" border class="analyzer-item">
            <span class="analyzer-name mono">{{ a.value }}</span>
            <span class="analyzer-label">{{ a.label }}</span>
            <el-tag v-if="!a.available" size="small" type="info">需安装 IK 插件</el-tag>
            <el-tag v-else-if="a.value === es.activeAnalyzer" size="small" type="success">当前生效</el-tag>
          </el-radio>
        </el-radio-group>
        <div class="actions">
          <el-button type="primary" :loading="submitting" :disabled="running || !selectedAnalyzer" @click="submitRebuild">
            {{ running ? '重建进行中…' : (es.legacyLayout ? '重建并迁移到别名架构' : '开始重建并切换') }}
          </el-button>
          <span class="hint">重建与切换期间检索、采集、写入均不中断；回灌数据来自权威源 MySQL。</span>
        </div>
      </div>

      <div class="panel" v-if="showProgress">
        <div class="panel-title">重建进度</div>
        <div class="progress-head">
          <el-tag :type="phaseType(es.phase)" size="large">{{ phaseText(es.phase) }}</el-tag>
          <span class="progress-msg">{{ es.message || '-' }}</span>
        </div>
        <el-progress :percentage="progressPercent" :stroke-width="10"
          :indeterminate="!!es.running"
          :status="es.phase === 'FAILED' ? 'exception' : (es.phase === 'DONE' ? 'success' : undefined)" />
        <el-descriptions :column="3" border size="small" class="progress-meta">
          <el-descriptions-item label="目标分词器">{{ es.targetAnalyzer || '-' }}</el-descriptions-item>
          <el-descriptions-item label="目标物理索引"><span class="mono">{{ es.targetIndex || '-' }}</span></el-descriptions-item>
          <el-descriptions-item label="旧物理索引"><span class="mono">{{ es.previousIndex || '-' }}</span></el-descriptions-item>
          <el-descriptions-item label="已处理条数">{{ es.processed ?? 0 }}</el-descriptions-item>
          <el-descriptions-item label="其中追平条数">{{ es.catchupProcessed ?? 0 }}</el-descriptions-item>
          <el-descriptions-item label="游标 lastId">{{ es.lastId ?? 0 }}</el-descriptions-item>
          <el-descriptions-item label="开始时间">{{ fmtTime(es.startedAt) }}</el-descriptions-item>
          <el-descriptions-item label="结束时间">{{ fmtTime(es.finishedAt) }}</el-descriptions-item>
          <el-descriptions-item label="最近结果">{{ es.lastResult || '-' }}</el-descriptions-item>
        </el-descriptions>
      </div>

      <div class="panel">
        <div class="panel-title">写入统计</div>
        <div class="stats">
          <span>已写入 ES：<b>{{ es.writer?.indexedTotal ?? 0 }}</b> 条</span>
          <span>写入失败：<b>{{ es.writer?.failedTotal ?? 0 }}</b> 条</span>
          <span>配置分词器：<b class="mono">{{ es.configuredAnalyzer || '-' }}</b>（重启默认值，不影响当前索引）</span>
        </div>
      </div>
    </template>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onUnmounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { searchApi } from '@/api'

const ANALYZER_NAMES = {
  ngram: '内置 ngram（子串召回高）',
  ik_smart: 'IK 智能分词（词级精度）',
  ik_max_word: 'IK 最细粒度分词（召回优先）'
}
const PHASE_TEXT = {
  IDLE: '空闲',
  QUEUED: '已提交',
  PREPARING: '准备建索引',
  BUILDING: '全量回灌',
  CATCHUP: '追平增量',
  SWITCHING: '原子切换别名',
  RECONCILING: '补齐边界增量',
  DONE: '已完成',
  FAILED: '失败'
}
const PHASE_TYPE = {
  IDLE: 'info',
  DONE: 'success',
  FAILED: 'danger'
}

const loading = ref(false)
const submitting = ref(false)
const loaded = ref(false)
const selectedAnalyzer = ref('')
const status = reactive({ engine: '', engineName: '', available: false })
const es = ref({ analyzers: [], writer: {} })
let pollTimer = null

const isEs = computed(() => status.engine === 'elasticsearch')
const running = computed(() => !!es.value.running)
const showProgress = computed(() => running.value || (es.value.phase && es.value.phase !== 'IDLE'))
const progressPercent = computed(() => {
  if (es.value.phase === 'DONE' || es.value.phase === 'FAILED') return 100
  return running.value ? 50 : 0
})

function analyzerLabel(code) {
  return ANALYZER_NAMES[code] || code || '-'
}
function phaseText(p) {
  return PHASE_TEXT[p] || p || '-'
}
function phaseType(p) {
  return PHASE_TYPE[p] || 'warning'
}
function fmtTime(ms) {
  if (!ms) return '-'
  const d = new Date(ms)
  const p = n => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

function clearPoll() {
  if (pollTimer) {
    clearInterval(pollTimer)
    pollTimer = null
  }
}
function schedulePoll() {
  if (pollTimer) return
  pollTimer = setInterval(() => loadEs(true), 1500)
}

async function loadEs(silent = false) {
  try {
    const res = await searchApi.esStatus()
    const d = res.data || {}
    es.value = { analyzers: [], writer: {}, ...d }
    if (!selectedAnalyzer.value || !(d.analyzers || []).some(a => a.value === selectedAnalyzer.value && a.available)) {
      const active = d.activeAnalyzer || d.configuredAnalyzer || 'ngram'
      const opt = (d.analyzers || []).find(a => a.value === active && a.available)
      selectedAnalyzer.value = opt ? opt.value : ((d.analyzers || []).find(a => a.available)?.value || active)
    }
    if (d.running) schedulePoll()
    else clearPoll()
  } catch (e) {
    clearPoll()
    if (!silent) { /* 具体错误由请求拦截器提示 */ }
  }
}

async function load() {
  loading.value = true
  try {
    const res = await searchApi.status()
    const d = res.data || {}
    Object.assign(status, { engine: '', engineName: '', available: false, ...d })
    loaded.value = true
    if (d.engine === 'elasticsearch') {
      await loadEs()
    } else {
      clearPoll()
      es.value = { analyzers: [], writer: {} }
    }
  } catch (e) {
    // 请求拦截器已提示
  } finally {
    loading.value = false
  }
}

async function submitRebuild() {
  const target = selectedAnalyzer.value
  if (!target) return
  const action = es.value.legacyLayout ? '重建并迁移到别名架构' : '重建并原子切换'
  try {
    await ElMessageBox.confirm(
      `将按分词器「${target}」从 MySQL 全量构建新索引并${action}。切换前旧索引持续可检索，数据不会丢失。是否继续？`,
      '切换分词器',
      { confirmButtonText: '开始重建', cancelButtonText: '取消', type: 'warning' }
    )
  } catch {
    return
  }
  submitting.value = true
  try {
    const res = await searchApi.reanalyze(target)
    ElMessage.success(res.data?.message || '重建任务已提交')
    await loadEs(true)
  } catch (e) {
    // 请求拦截器已提示（400/409 等）
  } finally {
    submitting.value = false
  }
}

onMounted(load)
onUnmounted(clearPoll)
</script>

<style scoped>
.search-engine-page { padding: 16px; }
.page-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; margin-bottom: 14px; }
.page-head h2 { margin: 0 0 6px; font-size: 18px; font-weight: 600; }
.page-sub { margin: 0; font-size: 13px; color: #909399; }
.tip { margin-bottom: 14px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 14px; }
.card { background: #fff; border: 1px solid #ebeef5; border-radius: 6px; padding: 14px 16px; }
.card-label { font-size: 12px; color: #909399; margin-bottom: 8px; }
.card-value { font-size: 18px; font-weight: 600; color: #303133; margin-bottom: 8px; word-break: break-all; }
.card-value.small { font-size: 13px; }
.card-sub { font-size: 12px; color: #909399; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.panel { background: #fff; border: 1px solid #ebeef5; border-radius: 6px; padding: 16px; margin-bottom: 14px; }
.panel-title { font-size: 14px; font-weight: 600; color: #303133; margin-bottom: 8px; }
.panel-desc { font-size: 13px; color: #606266; line-height: 1.7; margin: 0 0 14px; }
.analyzer-group { display: flex; flex-direction: column; align-items: stretch; gap: 10px; margin-bottom: 14px; }
.analyzer-item { margin: 0 !important; height: auto; padding: 10px 14px; display: flex; align-items: center; }
.analyzer-item :deep(.el-radio__label) { display: inline-flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.analyzer-name { font-weight: 600; color: #303133; }
.analyzer-label { color: #606266; font-size: 13px; }
.actions { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.hint { font-size: 12px; color: #909399; }
.progress-head { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
.progress-msg { font-size: 13px; color: #606266; }
.progress-meta { margin-top: 14px; }
.stats { display: flex; gap: 24px; flex-wrap: wrap; font-size: 13px; color: #606266; }
.stats b { color: #303133; }
</style>
