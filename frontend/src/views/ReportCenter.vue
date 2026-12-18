<template>
  <div class="page-container">
    <el-row :gutter="16">
      <!-- 模板目录 -->
      <el-col :xs="24" :lg="8">
        <div class="card template-card">
          <div class="section-title"><el-icon><Files /></el-icon> 报表模板库 <el-tag size="small" type="primary">{{ total }}</el-tag></div>
          <el-form :model="filters" size="small" label-width="52px" class="filters">
            <el-form-item label="标准">
              <el-select v-model="filters.standardCode" clearable placeholder="全部标准" @change="resetAndLoad">
                <el-option v-for="s in facets.standards" :key="s.code" :label="s.name" :value="s.code" />
              </el-select>
            </el-form-item>
            <el-form-item label="类型">
              <el-select v-model="filters.reportType" clearable placeholder="全部类型" @change="resetAndLoad">
                <el-option v-for="t in facets.types" :key="t.code" :label="t.name" :value="t.name" />
              </el-select>
            </el-form-item>
            <el-row :gutter="8">
              <el-col :span="12">
                <el-form-item label="周期">
                  <el-select v-model="filters.period" clearable placeholder="全部" @change="resetAndLoad">
                    <el-option v-for="p in facets.periods" :key="p.code" :label="p.name" :value="p.code" />
                  </el-select>
                </el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="范围" label-width="40px">
                  <el-select v-model="filters.scope" clearable placeholder="全部" @change="resetAndLoad">
                    <el-option v-for="s in facets.scopes" :key="s.code" :label="s.name" :value="s.code" />
                  </el-select>
                </el-form-item>
              </el-col>
            </el-row>
            <el-form-item label="搜索">
              <el-input v-model="filters.keyword" placeholder="模板名称/编码" clearable @keyup.enter="resetAndLoad" />
            </el-form-item>
          </el-form>
          <div class="template-list" v-loading="listLoading">
            <div v-for="t in templates" :key="t.templateCode" class="template-item"
                 :class="{ active: selected === t.templateCode }" @click="selected = t.templateCode">
              <div class="tpl-icon"><el-icon :size="18"><Document /></el-icon></div>
              <div class="tpl-info">
                <div class="tpl-name">{{ t.templateName }}</div>
                <div class="tpl-code">{{ t.templateCode }}</div>
              </div>
            </div>
            <el-empty v-if="!templates.length && !listLoading" description="无匹配模板" :image-size="60" />
          </div>
          <div class="pager">
            <el-pagination v-model:current-page="page" :page-size="size" :total="total"
              layout="prev, pager, next" small @current-change="loadTemplates" />
          </div>
        </div>
      </el-col>

      <!-- 生成与预览 -->
      <el-col :xs="24" :lg="16">
        <div class="card report-main-card">
          <div class="gen-header">
            <div>
              <h3 style="margin:0 0 4px">{{ currentTemplate?.templateName || '请选择报表模板' }}</h3>
              <p style="margin:0;color:#909399;font-size:12px">{{ currentTemplate?.description || '预置合规报表模板，基于实时数据生成' }}</p>
            </div>
            <el-tag v-if="currentTemplate" size="small" effect="plain">{{ currentTemplate.reportType }}</el-tag>
          </div>
          <el-divider />
          <el-form :inline="true" :model="genForm">
            <el-form-item label="统计周期">
              <el-date-picker v-model="genForm.range" type="daterange" range-separator="至"
                start-placeholder="开始日期" end-placeholder="结束日期" class="report-range" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" icon="Document" :loading="generating" @click="generate">生成报表</el-button>
              <el-button icon="Download" :loading="exporting" @click="exportReport('pdf')">导出 PDF</el-button>
              <el-button icon="Download" :loading="exporting" @click="exportReport('word')">导出 Word</el-button>
            </el-form-item>
          </el-form>

          <div v-if="generated" class="report-preview">
            <div class="report-title">{{ currentTemplate?.templateName }}</div>
            <div class="report-meta">生成时间：{{ generateTime }} ｜ 统计周期：{{ formatRange }} ｜ 耗时 {{ report.elapsedMs || '-' }}</div>

            <h4>一、审计概况</h4>
            <el-row :gutter="12">
              <el-col :xs="12" :sm="6" v-for="s in reportStats" :key="s.label">
                <div class="report-stat"><div class="rs-value">{{ s.value }}</div><div class="rs-label">{{ s.label }}</div></div>
              </el-col>
            </el-row>

            <h4>二、日志量趋势</h4>
            <div ref="trendChart" class="chart report-chart"></div>

            <h4>三、威胁等级分布</h4>
            <el-table :data="threatRows" size="small" border>
              <el-table-column prop="name" label="威胁等级" />
              <el-table-column prop="cnt" label="告警数量" align="right" />
            </el-table>

            <h4>四、合规控制项符合性</h4>
            <el-table :data="controlItems" border size="small" style="width:100%">
              <el-table-column prop="item" label="控制域" width="150" />
              <el-table-column prop="desc" label="控制点说明" min-width="240" show-overflow-tooltip />
              <el-table-column prop="result" label="评估结果" width="110" align="center">
                <template #default="{ row }">
                  <el-tag :type="row.result === '符合' ? 'success' : row.result === '基本符合' ? 'warning' : 'danger'" size="small">{{ row.result }}</el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="score" label="符合度" width="160">
                <template #default="{ row }"><el-progress :percentage="Number(row.score || 0)" :stroke-width="10" /></template>
              </el-table-column>
            </el-table>

            <div class="report-conclusion">
              <h4>五、审计结论</h4>
              <p>{{ report.conclusion || '暂无结论' }}</p>
            </div>
          </div>
          <el-empty v-else description="选择模板并点击「生成报表」" :image-size="100" />

          <el-divider />
          <div class="section-title"><el-icon><Clock /></el-icon> 生成与导出历史</div>
          <el-table :data="records" size="small" max-height="220">
            <el-table-column prop="templateName" label="报表" min-width="180" show-overflow-tooltip />
            <el-table-column prop="format" label="格式" width="90" />
            <el-table-column prop="score" label="得分" width="80" />
            <el-table-column prop="createdBy" label="操作人" width="110" />
            <el-table-column prop="createTime" label="时间" width="170" />
          </el-table>
        </div>
      </el-col>
    </el-row>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onUnmounted, nextTick } from 'vue'
import { ElMessage } from 'element-plus'
import * as echarts from 'echarts'
import { reportHubApi } from '@/api'

const LEVEL_NAMES = { 5:'严重(5级)', 4:'高危(4级)', 3:'中危(3级)', 2:'低危(2级)', 1:'信息(1级)' }
const facets = ref({ standards: [], types: [], periods: [], scopes: [] })
const filters = reactive({ standardCode: '', reportType: '', period: '', scope: '', keyword: '' })
const templates = ref([]), total = ref(0), page = ref(1), size = ref(12)
const selected = ref(''), listLoading = ref(false), generating = ref(false), exporting = ref(false)
const genForm = reactive({ range: [] }), generated = ref(false), report = ref({}), generateTime = ref('')
const records = ref([]), trendChart = ref()
let chart = null

const currentTemplate = computed(() => templates.value.find(t => t.templateCode === selected.value))
const pad = n => String(n).padStart(2, '0')
const fmtDay = d => `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}`
const formatRange = computed(() => genForm.range?.length === 2
  ? `${fmtDay(new Date(genForm.range[0]))} ~ ${fmtDay(new Date(genForm.range[1]))}` : '按模板默认周期')
const controlItems = computed(() => report.value.controlItems || [])
const reportStats = computed(() => {
  const o = report.value.overview || {}
  return [
    { label:'日志总量', value: Number(report.value.rangeLogCount ?? o.totalLogs ?? 0).toLocaleString() },
    { label:'安全告警', value: Number(report.value.rangeAlertCount ?? o.totalAlerts ?? 0).toLocaleString() },
    { label:'高危事件', value: Number(report.value.highCount ?? 0).toLocaleString() },
    { label:'合规得分', value: report.value.complianceScore ?? 0 }
  ]
})
const threatRows = computed(() => (report.value.threatDistribution || [])
  .map(x => ({ name: LEVEL_NAMES[x.threatLevel] || `等级${x.threatLevel}`, cnt: Number(x.cnt || 0) })))

async function loadFacets() {
  try { facets.value = (await reportHubApi.facets())?.data || {} } catch (e) { /* ignore */ }
}
async function loadTemplates() {
  listLoading.value = true
  try {
    const res = await reportHubApi.list({ page: page.value, size: size.value, ...filters })
    templates.value = res?.data?.list || []
    total.value = res?.data?.total || 0
    if (!templates.value.some(t => t.templateCode === selected.value)) {
      selected.value = templates.value[0]?.templateCode || ''
    }
  } catch (e) { templates.value = [] }
  finally { listLoading.value = false }
}
function resetAndLoad() { page.value = 1; loadTemplates() }
async function loadRecords() {
  try { records.value = (await reportHubApi.records({ page: 1, size: 20 }))?.data?.records || [] }
  catch (e) { records.value = [] }
}
function payload() {
  const p = { templateCode: selected.value }
  if (genForm.range?.length === 2) {
    p.startTime = fmtDay(new Date(genForm.range[0]))
    p.endTime = fmtDay(new Date(genForm.range[1]))
  }
  return p
}
async function generate() {
  if (!selected.value) { ElMessage.warning('请先选择报表模板'); return }
  generating.value = true
  try {
    report.value = (await reportHubApi.generate(payload()))?.data || {}
    generated.value = true
    generateTime.value = new Date().toLocaleString('zh-CN')
    await nextTick(); renderChart()
    ElMessage.success('报表生成成功')
    loadRecords()
  } finally { generating.value = false }
}
function renderChart() {
  if (!trendChart.value) return
  chart?.dispose(); chart = echarts.init(trendChart.value)
  const rows = report.value.trend || []
  chart.setOption({
    grid: { left: 46, right: 18, top: 22, bottom: 34 },
    tooltip: { trigger: 'axis' },
    xAxis: { type:'category', data: rows.map(r => r.bucket), axisLabel: { fontSize:10, rotate: rows.length > 12 ? 35 : 0 } },
    yAxis: { type:'value', axisLabel: { fontSize:10 } },
    series: [{ type:'bar', barMaxWidth:18, data: rows.map(r => r.cnt), itemStyle: { color:'#409eff', borderRadius:[3,3,0,0] } }]
  })
}
async function exportReport(format) {
  if (!generated.value) { ElMessage.warning('请先生成报表'); return }
  exporting.value = true
  try {
    const blob = format === 'pdf' ? await reportHubApi.exportPdf(payload()) : await reportHubApi.exportWord(payload())
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${currentTemplate.value?.templateName || '报表'}-${fmtDay(new Date())}.${format}`
    document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url)
    ElMessage.success(`${format.toUpperCase()} 已生成`)
    loadRecords()
  } catch (e) {
    const data = e?.response?.data
    let msg = `${format.toUpperCase()} 导出失败`
    if (data instanceof Blob) { try { msg = JSON.parse(await data.text())?.message || msg } catch (_) {} }
    else if (data?.message) msg = data.message
    ElMessage.warning(msg)
  } finally { exporting.value = false }
}
function onResize() { chart?.resize() }
onMounted(async () => {
  const end = new Date(), start = new Date(Date.now() - 29 * 86400000)
  genForm.range = [start, end]
  await loadFacets(); await loadTemplates(); loadRecords()
  window.addEventListener('resize', onResize)
})
onUnmounted(() => { window.removeEventListener('resize', onResize); chart?.dispose() })
</script>

<style scoped>
.section-title { display:flex; align-items:center; gap:6px; font-weight:600; margin-bottom:12px; }
.template-card { overflow:hidden; }
.filters { padding:12px 14px 0; }
.filters :deep(.el-form-item) { margin-bottom:10px; }
.template-list { max-height:520px; overflow-y:auto; }
.template-item { display:flex; gap:10px; padding:10px 14px; border-bottom:1px solid #ebeef5; cursor:pointer; transition:.2s; }
.template-item:hover { background:#f5f7fa; }
.template-item.active { background:#ecf5ff; border-left:3px solid #409eff; }
.tpl-icon { width:34px; height:34px; border-radius:8px; background:#ecf5ff; color:#409eff; display:flex; align-items:center; justify-content:center; flex-shrink:0; }
.tpl-name { font-size:13px; font-weight:600; }
.tpl-code { font-size:10px; color:#a0a8b5; margin-top:3px; }
.gen-header { display:flex; justify-content:space-between; align-items:flex-start; gap:12px; }
.report-preview { margin-top:16px; padding:22px; border:1px solid #ebeef5; border-radius:6px; background:#fafafa; }
.report-title { font-size:20px; font-weight:700; text-align:center; color:#1a2b4a; }
.report-meta { text-align:center; font-size:12px; color:#909399; margin:8px 0 20px; }
.report-preview h4 { font-size:14px; margin:20px 0 10px; padding-left:10px; border-left:3px solid #409eff; }
.report-stat { background:#fff; border-radius:6px; padding:12px; text-align:center; box-shadow:0 1px 3px rgba(0,0,0,.06); }
.rs-value { font-size:20px; font-weight:700; color:#1a56db; }
.rs-label { font-size:11px; color:#909399; margin-top:3px; }
.report-conclusion { background:#fff; border-radius:6px; padding:12px 16px; margin-top:10px; }
.report-conclusion p { font-size:13px; line-height:1.8; color:#606266; margin:6px 0; }
.report-main-card { padding:20px; }
.report-range { width:270px; max-width:100%; }
.report-chart { width:100%; height:200px; }
.pager { display:flex; justify-content:center; padding:10px; }
@media (max-width:991px) { .report-main-card{padding:16px} .template-list{max-height:320px} .report-preview{padding:14px} }
@media (max-width:767px) { .report-range{width:100%} .report-chart{height:170px} .report-preview{padding:10px} }
</style>
