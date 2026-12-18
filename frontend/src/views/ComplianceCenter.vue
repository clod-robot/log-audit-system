<template>
  <div class="page-container">
    <div class="card">
      <div class="page-header">
        <div>
          <h2>合规态势</h2>
          <p class="sub">内置等保2.0 / 网络安全法 / SOX / ISO27001 标准，基于系统实时数据动态核验</p>
        </div>
        <div>
          <el-button icon="Refresh" :loading="loading" @click="loadOverview">刷新态势</el-button>
          <el-button type="primary" icon="RefreshRight" :loading="evaluating" @click="evaluate">重新评估</el-button>
        </div>
      </div>
    </div>

    <!-- 四大标准卡片 -->
    <el-row :gutter="16" class="std-row">
      <el-col v-for="s in standards" :key="s.standardCode" :xs="24" :sm="12" :lg="6">
        <div class="card std-card" :class="{ active: current === s.standardCode }" @click="select(s.standardCode)">
          <div class="std-top">
            <div class="std-icon"><el-icon :size="22"><CircleCheck /></el-icon></div>
            <el-tag size="small" effect="plain">{{ s.version }}</el-tag>
          </div>
          <div class="std-name">{{ s.shortName || s.standardCode }}</div>
          <div class="std-score">
            <span class="num">{{ s.score }}</span><span class="unit">分</span>
            <el-progress :percentage="Number(s.score || 0)" :stroke-width="8" :show-text="false"
              :color="scoreColor(s.score)" style="margin-top:8px" />
          </div>
          <div class="std-foot">
            <span>检查项 {{ s.totalChecks }}</span>
            <span>符合 {{ s.compliantCount }}</span>
            <span>待核查 {{ s.pendingCount }}</span>
          </div>
        </div>
      </el-col>
    </el-row>

    <el-row :gutter="16">
      <el-col :xs="24" :lg="16">
        <div class="card">
          <div class="section-title">
            <el-icon><List /></el-icon> 检查项明细
            <el-select v-model="domain" clearable placeholder="全部控制域" size="small" style="width:200px;margin-left:auto">
              <el-option v-for="d in domains" :key="d" :label="d" :value="d" />
            </el-select>
          </div>
          <el-table :data="checks" size="small" border v-loading="checkLoading" max-height="480">
            <el-table-column prop="checkCode" label="编码" width="150" />
            <el-table-column prop="domain" label="控制域" width="140" show-overflow-tooltip />
            <el-table-column prop="controlItem" label="控制项" min-width="160" show-overflow-tooltip />
            <el-table-column prop="checkType" label="方式" width="80" align="center">
              <template #default="{ row }">
                <el-tag :type="row.checkType === 'AUTO' ? 'primary' : 'info'" size="small">{{ row.checkType }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="resultText" label="状态" width="100" align="center">
              <template #default="{ row }">
                <el-tag :type="row.result === 'COMPLIANT' ? 'success' : row.result === 'NON_COMPLIANT' ? 'danger' : 'warning'" size="small">
                  {{ row.resultText }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="reason" label="判定依据" min-width="280" show-overflow-tooltip />
          </el-table>
          <div class="pager">
            <el-pagination v-model:current-page="page" v-model:page-size="size" :total="total"
              layout="total, prev, pager, next" small @current-change="loadChecks" />
          </div>
        </div>
      </el-col>

      <el-col :xs="24" :lg="8">
        <div class="card" style="margin-bottom:16px">
          <div class="section-title"><el-icon><TrendCharts /></el-icon> 合规得分趋势</div>
          <div ref="trendChart" class="chart"></div>
        </div>
        <div class="card">
          <div class="section-title"><el-icon><DataAnalysis /></el-icon> 控制域符合度</div>
          <div ref="domainChart" class="chart"></div>
        </div>
      </el-col>
    </el-row>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onUnmounted, nextTick } from 'vue'
import { ElMessage } from 'element-plus'
import * as echarts from 'echarts'
import { complianceApi } from '@/api'

const loading = ref(false), evaluating = ref(false), checkLoading = ref(false)
const standards = ref([]), current = ref('DJCP20'), domains = ref([])
const checks = ref([]), page = ref(1), size = ref(20), total = ref(0), domain = ref('')
const overview = ref({})
const trendChart = ref(), domainChart = ref()
let trendIns = null, domainIns = null

const currentStd = computed(() => standards.value.find(s => s.standardCode === current.value) || {})
const scoreColor = (v) => Number(v) >= 85 ? '#67c23a' : Number(v) >= 70 ? '#e6a23c' : '#f56c6c'

async function loadOverview() {
  loading.value = true
  try {
    const res = await complianceApi.overview()
    overview.value = res?.data || {}
    standards.value = overview.value.standards || []
    if (!standards.value.some(s => s.standardCode === current.value) && standards.value.length) {
      current.value = standards.value[0].standardCode
    }
    await Promise.all([loadChecks(), loadHistory(), loadDomains()])
    nextTick(() => renderCharts())
  } catch (e) { /* request 层已提示 */ }
  finally { loading.value = false }
}

async function loadDomains() {
  try {
    const res = await complianceApi.domains(current.value)
    domains.value = res?.data || []
  } catch (e) { domains.value = [] }
}

async function loadChecks() {
  checkLoading.value = true
  try {
    const res = await complianceApi.checks({ page: page.value, size: size.value, standardCode: current.value, domain: domain.value || undefined })
    checks.value = res?.data?.list || []
    total.value = res?.data?.total || 0
  } catch (e) { checks.value = [] }
  finally { checkLoading.value = false }
}

async function loadHistory() {
  try {
    const res = await complianceApi.history({ standardCode: current.value, limit: 20 })
    history.value = res?.data || []
  } catch (e) { history.value = [] }
}
const history = ref([])

async function evaluate() {
  evaluating.value = true
  try {
    const res = await complianceApi.evaluate(current.value)
    const d = res?.data || {}
    ElMessage.success(`评估完成：${d.score ?? 0} 分（符合 ${d.compliantCount ?? 0} / 不符合 ${d.nonCompliantCount ?? 0}）`)
    await loadOverview()
  } finally { evaluating.value = false }
}

function select(code) {
  if (current.value === code) return
  current.value = code
  page.value = 1
  loadChecks(); loadHistory(); loadDomains()
}

function renderCharts() {
  if (trendChart.value) {
    trendIns?.dispose(); trendIns = echarts.init(trendChart.value)
    const rows = [...history.value].reverse()
    trendIns.setOption({
      grid: { left: 36, right: 16, top: 24, bottom: 28 },
      xAxis: { type: 'category', data: rows.map(r => (r.createTime || '').slice(5, 16)), axisLabel: { fontSize: 10, rotate: 30 } },
      yAxis: { type: 'value', min: 0, max: 100, axisLabel: { fontSize: 10 } },
      tooltip: { trigger: 'axis' },
      series: [{ type: 'line', smooth: true, symbolSize: 6,
        data: rows.map(r => r.score), lineStyle: { color: '#409eff', width: 2 },
        itemStyle: { color: '#409eff' }, areaStyle: { color: 'rgba(64,158,255,.12)' } }]
    })
  }
  if (domainChart.value) {
    domainIns?.dispose(); domainIns = echarts.init(domainChart.value)
    const std = currentStd.value
    const byDomain = std?.byDomain || {}
    const keys = Object.keys(byDomain).slice(0, 10)
    domainIns.setOption({
      grid: { left: 100, right: 24, top: 16, bottom: 24 },
      xAxis: { type: 'value', max: 100, axisLabel: { fontSize: 10 } },
      yAxis: { type: 'category', data: keys, axisLabel: { fontSize: 10, width: 90, overflow: 'truncate' } },
      tooltip: { trigger: 'axis' },
      series: [{ type: 'bar', barWidth: 12,
        data: keys.map(k => {
          const c = standards.value.find(s => s.standardCode === current.value)
          const total = c?.totalChecks ? Math.max(1, c.totalChecks / Math.max(1, keys.length)) : 1
          return Math.round((byDomain[k] || 0) * 100 / total)
        }),
        itemStyle: { color: '#67c23a', borderRadius: [0, 4, 4, 0] } }]
    })
  }
}

function onResize() { trendIns?.resize(); domainIns?.resize() }
onMounted(() => { loadOverview(); window.addEventListener('resize', onResize) })
onUnmounted(() => { window.removeEventListener('resize', onResize); trendIns?.dispose(); domainIns?.dispose() })
</script>

<style scoped>
.page-header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
.page-header h2 { margin:0 0 4px; font-size:20px; }
.sub { margin:0; font-size:12px; color:#909399; }
.std-row { margin-top:16px; }
.std-card { padding:16px; cursor:pointer; transition:.2s; border:2px solid transparent; }
.std-card:hover { transform:translateY(-2px); box-shadow:0 6px 18px rgba(0,0,0,.08); }
.std-card.active { border-color:#409eff; }
.std-top { display:flex; justify-content:space-between; align-items:center; }
.std-icon { width:40px; height:40px; border-radius:10px; display:flex; align-items:center; justify-content:center;
  background:#ecf5ff; color:#409eff; }
.std-name { margin-top:10px; font-size:14px; font-weight:600; }
.std-score { margin-top:8px; }
.std-score .num { font-size:28px; font-weight:700; color:#1a56db; }
.std-score .unit { font-size:12px; color:#909399; margin-left:2px; }
.std-foot { display:flex; justify-content:space-between; margin-top:12px; font-size:11px; color:#909399; }
.section-title { display:flex; align-items:center; gap:6px; font-weight:600; margin-bottom:12px; }
.pager { display:flex; justify-content:flex-end; margin-top:12px; }
.chart { width:100%; height:220px; }
@media (max-width:991px) { .chart { height:200px; } }
</style>
