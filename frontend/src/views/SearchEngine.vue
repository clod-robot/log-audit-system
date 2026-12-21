<template>
  <div class="page-container search-engine-page">
    <div class="page-head">
      <div>
        <h2>检索引擎</h2>
        <p class="page-sub">按周索引 + 读写别名 + ILM；检索走读别名覆盖全部周索引，写入只落当前周索引。切换分词器只影响新索引，历史索引保留原分词器，零重建不停服务。</p>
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
          <div class="card-label">读别名（检索）</div>
          <div class="card-value mono">{{ es.alias || status.index || '-' }}</div>
          <div class="card-sub">覆盖全部 {{ es.indexCount ?? 0 }} 个周索引</div>
        </div>
        <div class="card">
          <div class="card-label">写别名（写入）</div>
          <div class="card-value mono">{{ es.writeAlias || '-' }}</div>
          <div class="card-sub">仅指向当前周索引</div>
        </div>
        <div class="card">
          <div class="card-label">当前周索引</div>
          <div class="card-value mono small">{{ es.activeIndex || '尚未创建' }}</div>
          <div class="card-sub">
            <el-tag v-if="es.legacyLayout" size="small" type="warning">旧版布局（待迁移）</el-tag>
            <span v-else>分词器：{{ analyzerLabel(es.activeAnalyzer) }} · 周期 {{ es.currentWeek || '-' }}</span>
          </div>
        </div>
        <div class="card">
          <div class="card-label">分片 / 副本</div>
          <div class="card-value">{{ es.shards ?? '-' }} / {{ es.replicas ?? '-' }}</div>
          <div class="card-sub">粒度 {{ es.indexGranularity || '-' }} · 留存 {{ es.retentionDays ?? '-' }} 天</div>
        </div>
        <div class="card">
          <div class="card-label">ILM 生命周期</div>
          <div class="card-value">{{ es.ilmEnabled ? '已启用' : '未启用' }}</div>
          <div class="card-sub mono">{{ es.ilmPolicy || '-' }}</div>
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
        <div class="panel-title">切换分词器（只影响新索引）</div>
        <p class="panel-desc">
          分词器是索引级设置，Elasticsearch 不支持原地修改。提交后将更新目标分词器并立即滚动一个新周索引，
          新数据用新分词器；<b>历史索引保留原分词器、仍可检索</b>，全程不重建、不停服务。
          如需让历史数据也换分词器，只能走下方全量重建（归档回灌 + MySQL 补尾，成本高，不推荐）。
        </p>
        <el-radio-group v-model="selectedAnalyzer" class="analyzer-group">
          <el-radio v-for="a in es.analyzers || []" :key="a.value" :label="a.value"
            :disabled="!a.available || submitting" border class="analyzer-item">
            <span class="analyzer-name mono">{{ a.value }}</span>
            <span class="analyzer-label">{{ a.label }}</span>
            <el-tag v-if="!a.available" size="small" type="info">需安装 IK 插件</el-tag>
            <el-tag v-else-if="a.value === es.activeAnalyzer" size="small" type="success">当前生效</el-tag>
          </el-radio>
        </el-radio-group>
        <div class="actions">
          <el-button type="primary" :loading="submitting" :disabled="submitting || !selectedAnalyzer" @click="submitSwitch">
            切换并滚动新索引
          </el-button>
          <span class="hint">切换只影响新索引，历史数据与检索不中断；无需全量回灌 MySQL。</span>
        </div>
      </div>

      <div class="panel">
        <div class="panel-title">全量重建（归档回灌 + MySQL 补尾）</div>
        <p class="panel-desc">
          应急修复手段：新建物理索引，先从<b>归档历史</b>流式回灌（SHA-256 校验，损坏归档自动跳过），
          再从<b>MySQL 近期</b>补尾，完成后原子切换别名。可恢复 MySQL 短留期外的历史数据（最长按归档留存）。
          <b>36.5 亿条规模下耗时数小时且需双倍磁盘</b>，正常分词器切换请用上方「切换并滚动新索引」，不要用全量重建。
        </p>
        <div class="actions">
          <el-button type="danger" plain :loading="reindexing || es.running" :disabled="reindexing || es.running" @click="submitReindex">
            {{ es.running ? '重建进行中…' : '从归档 + MySQL 全量重建' }}
          </el-button>
          <span class="hint">
            {{ es.replayArchivesEnabled === false ? '归档回灌已关闭（仅 MySQL 短留期）' : '已启用归档回灌' }}
          </span>
        </div>
        <el-descriptions v-if="es.running || es.phase === 'DONE' || es.phase === 'FAILED'" :column="3" border size="small" style="margin-top:14px">
          <el-descriptions-item label="阶段">{{ es.phase || '-' }}</el-descriptions-item>
          <el-descriptions-item label="信息" :span="2">{{ es.message || '-' }}</el-descriptions-item>
          <el-descriptions-item label="已处理">{{ es.processed ?? 0 }}</el-descriptions-item>
          <el-descriptions-item label="归档回灌条数">{{ es.archiveRecords ?? 0 }}</el-descriptions-item>
          <el-descriptions-item label="归档 扫描/跳过">{{ es.archiveArchivesScanned ?? 0 }} / {{ es.archiveArchivesSkipped ?? 0 }}</el-descriptions-item>
          <el-descriptions-item label="目标索引" :span="2"><span class="mono">{{ es.targetIndex || '-' }}</span></el-descriptions-item>
          <el-descriptions-item label="最近结果">{{ es.lastResult || '-' }}</el-descriptions-item>
        </el-descriptions>
      </div>

      <div class="panel">
        <div class="panel-title">周索引列表</div>
        <div class="index-list">
          <el-tag v-for="idx in es.indices || []" :key="idx" class="index-tag"
            :type="idx === es.activeIndex ? 'success' : 'info'" size="small" effect="plain">
            {{ idx }}
          </el-tag>
          <span v-if="!(es.indices || []).length" class="hint">尚无索引（首次写入或启动后自动创建）</span>
        </div>
        <p class="hint" style="margin-top:10px">读别名覆盖以上全部索引；写入只落当前周索引（绿色）；过期索引由 ILM 按 {{ es.retentionDays ?? 365 }} 天自动删除。</p>
      </div>

      <div class="panel">
        <div class="panel-title">写入统计</div>
        <div class="stats">
          <span>已写入 ES：<b>{{ es.writer?.indexedTotal ?? 0 }}</b> 条</span>
          <span>写入失败：<b>{{ es.writer?.failedTotal ?? 0 }}</b> 条</span>
          <span>目标分词器：<b class="mono">{{ es.configuredAnalyzer || '-' }}</b>（新索引用；重启后由 AUDIT_ES_ANALYZER 决定）</span>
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

const loading = ref(false)
const submitting = ref(false)
const reindexing = ref(false)
const loaded = ref(false)
const selectedAnalyzer = ref('')
const status = reactive({ engine: '', engineName: '', available: false })
const es = ref({ analyzers: [], writer: {} })
let reindexTimer = null

const isEs = computed(() => status.engine === 'elasticsearch')

function clearReindexPoll() {
  if (reindexTimer) {
    clearInterval(reindexTimer)
    reindexTimer = null
  }
}
function startReindexPoll() {
  if (reindexTimer) return
  reindexTimer = setInterval(async () => {
    await loadEs()
    if (!es.value.running) {
      clearReindexPoll()
      reindexing.value = false
    }
  }, 3000)
}

function analyzerLabel(code) {
  return ANALYZER_NAMES[code] || code || '-'
}

async function loadEs() {
  try {
    const res = await searchApi.esStatus()
    const d = res.data || {}
    es.value = { analyzers: [], writer: {}, ...d }
    if (!selectedAnalyzer.value || !(d.analyzers || []).some(a => a.value === selectedAnalyzer.value && a.available)) {
      const active = d.activeAnalyzer || d.configuredAnalyzer || 'ngram'
      const opt = (d.analyzers || []).find(a => a.value === active && a.available)
      selectedAnalyzer.value = opt ? opt.value : ((d.analyzers || []).find(a => a.available)?.value || active)
    }
    // 重建进行中则保持轮询，直到结束
    if (d.running) {
      reindexing.value = true
      startReindexPoll()
    } else {
      clearReindexPoll()
    }
  } catch (e) {
    /* 具体错误由请求拦截器提示 */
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
      es.value = { analyzers: [], writer: {} }
    }
  } catch (e) {
    // 请求拦截器已提示
  } finally {
    loading.value = false
  }
}

async function submitSwitch() {
  const target = selectedAnalyzer.value
  if (!target) return
  try {
    await ElMessageBox.confirm(
      `将切换分词器为「${target}」并滚动一个新周索引：新数据用新分词器，历史索引保留原分词器、仍可检索。全程不重建、不停服务。是否继续？`,
      '切换分词器',
      { confirmButtonText: '确认切换', cancelButtonText: '取消', type: 'warning' }
    )
  } catch {
    return
  }
  submitting.value = true
  try {
    const res = await searchApi.reanalyze(target)
    ElMessage.success(res.data?.message || '分词器已切换')
    await loadEs()
  } catch (e) {
    // 请求拦截器已提示（400/409 等）
  } finally {
    submitting.value = false
  }
}

async function submitReindex() {
  try {
    await ElMessageBox.confirm(
      '全量重建将新建物理索引，从归档历史（SHA-256 校验）+ MySQL 近期补尾全量回灌，完成后原子切换别名。36.5 亿条规模耗时数小时且需双倍磁盘。是否继续？',
      '全量重建（归档回灌）',
      { confirmButtonText: '开始重建', cancelButtonText: '取消', type: 'warning' }
    )
  } catch {
    return
  }
  reindexing.value = true
  try {
    const res = await searchApi.reindex()
    ElMessage.success(res.data?.message || '重建任务已提交')
    await loadEs()
    startReindexPoll()
  } catch (e) {
    reindexing.value = false
    // 请求拦截器已提示（409 等）
  }
}

onMounted(load)
onUnmounted(clearReindexPoll)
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
.index-list { display: flex; gap: 8px; flex-wrap: wrap; }
.index-tag { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.stats { display: flex; gap: 24px; flex-wrap: wrap; font-size: 13px; color: #606266; }
.stats b { color: #303133; }
</style>
