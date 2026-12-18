<template>
  <div class="page-container report-designer">
    <el-row :gutter="16">
      <el-col :xs="24" :lg="7">
        <div class="card list-card">
          <div class="card-header">
            <div class="card-title"><el-icon><Files /></el-icon> 我的报表</div>
            <el-button type="primary" icon="Plus" @click="newReport">新建</el-button>
          </div>
          <div class="saved-list">
            <div v-for="r in reports" :key="r.id" class="saved-item" :class="{active: form.id === r.id}" @click="loadReport(r)">
              <div class="saved-icon"><el-icon><Document /></el-icon></div>
              <div class="saved-info">
                <div class="saved-name">{{ r.reportName }}</div>
                <div class="saved-meta">
                  <el-tag size="small" effect="plain" round>{{ chartLabel(r.chartType) }}</el-tag>
                  <span>{{ dsLabel(r.datasource) }}</span>
                </div>
              </div>
              <el-button class="saved-del" link type="danger" icon="Delete" @click.stop="remove(r.id)" />
            </div>
            <el-empty v-if="!reports.length" description="暂无自定义报表" :image-size="90">
              <el-button type="primary" plain icon="Plus" @click="newReport">创建第一个报表</el-button>
            </el-empty>
          </div>
        </div>
      </el-col>

      <el-col :xs="24" :lg="17">
        <div class="card designer-card">
          <div class="card-header">
            <div class="card-title"><el-icon><EditPen /></el-icon> 报表设计器</div>
            <span class="header-hint">选择数据源与维度指标，预览后可保存或导出</span>
          </div>
          <el-form :model="form" label-width="96px" label-position="right" class="designer-form">
            <el-row :gutter="16">
              <el-col :xs="24" :sm="12">
                <el-form-item label="报表名称">
                  <el-input v-model="form.reportName" placeholder="如：高危告警来源统计" clearable />
                </el-form-item>
              </el-col>
              <el-col :xs="24" :sm="12">
                <el-form-item label="数据源">
                  <el-select v-model="form.datasource" style="width:100%" @change="onDsChange">
                    <el-option v-for="d in dict.datasources" :key="d.value" :label="d.label" :value="d.value" />
                  </el-select>
                </el-form-item>
              </el-col>
            </el-row>
            <el-row :gutter="16">
              <el-col :xs="24" :sm="12">
                <el-form-item label="分组维度">
                  <el-select v-model="form.dimensions" multiple collapse-tags collapse-tags-tooltip style="width:100%" placeholder="可多选，最多3个">
                    <el-option v-for="(col, key) in fieldOptions" :key="key" :label="key" :value="key" />
                  </el-select>
                </el-form-item>
              </el-col>
              <el-col :xs="24" :sm="12">
                <el-form-item label="统计指标">
                  <el-select v-model="form.metrics" multiple collapse-tags collapse-tags-tooltip style="width:100%">
                    <el-option v-for="(label, key) in dict.metrics" :key="key" :label="label" :value="key" />
                  </el-select>
                </el-form-item>
              </el-col>
            </el-row>
            <el-form-item label="过滤条件">
              <div class="filter-row">
                <el-date-picker v-model="filters.range" type="daterange" unlink-panels
                  start-placeholder="开始日期" end-placeholder="结束日期" class="filter-range" />
                <el-input v-model="filters.keyword" placeholder="关键词（原文/标题模糊匹配）" class="filter-kw" clearable prefix-icon="Search" />
              </div>
            </el-form-item>
            <el-form-item label="图表类型">
              <el-radio-group v-model="form.chartType" class="chart-type-group">
                <el-radio-button v-for="c in dict.charts" :key="c" :label="c">{{ chartLabel(c) }}</el-radio-button>
              </el-radio-group>
            </el-form-item>
            <el-form-item class="action-bar">
              <el-button type="primary" icon="View" :loading="running" @click="run">预览数据</el-button>
              <el-button icon="DocumentAdd" :loading="saving" @click="save">保存报表</el-button>
              <el-divider direction="vertical" />
              <el-button icon="Download" @click="download('csv')">导出 CSV</el-button>
              <el-button icon="Download" @click="download('word')">导出 Word</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="card preview-card" v-if="result">
          <div class="card-header">
            <div class="card-title"><el-icon><DataAnalysis /></el-icon> 数据预览</div>
            <el-tag effect="plain" round type="info" class="elapsed">命中 {{ result.total }} 行 · {{ result.elapsedMs }}ms</el-tag>
          </div>
          <div v-if="form.chartType !== 'table'" ref="chartBox" class="chart"></div>
          <el-table :data="result.rows" border max-height="420" class="preview-table">
            <el-table-column v-for="c in result.columns" :key="c" :prop="c" :label="columnName(c)" min-width="150" show-overflow-tooltip />
          </el-table>
        </div>
      </el-col>
    </el-row>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onUnmounted, nextTick } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import * as echarts from 'echarts'
import { customReportApi } from '@/api'

const dict = ref({ datasources: [], fields: {}, metrics: {}, charts: [] })
const reports = ref([])
const form = reactive({ id: null, reportName: '', datasource: 'audit_log', dimensions: [], metrics: ['count'], chartType: 'bar', description: '' })
const filters = reactive({ range: [], keyword: '' })
const result = ref(null), running = ref(false), saving = ref(false), chartBox = ref()
let chart = null

const CHART_LABELS = { bar: '柱状图', line: '折线图', pie: '饼图', table: '表格' }
const chartLabel = (c) => CHART_LABELS[c] || c
const dsLabel = (v) => (dict.value.datasources || []).find(d => d.value === v)?.label || v || '-'

const fieldOptions = computed(() => dict.value.fields?.[form.datasource] || {})
const columnName = (c) => (result.value?.columnNames || [])[result.value?.columns?.indexOf(c)] || c

function newReport() {
  Object.assign(form, { id: null, reportName: '', datasource: 'audit_log', dimensions: [], metrics: ['count'], chartType: 'bar' })
  filters.range = []; filters.keyword = ''; result.value = null
}
function onDsChange() { form.dimensions = [] }
function loadReport(r) {
  Object.assign(form, {
    id: r.id, reportName: r.reportName, datasource: r.datasource,
    dimensions: safeJson(r.dimensionsJson), metrics: safeJson(r.metricsJson),
    chartType: r.chartType || 'bar', description: r.description || ''
  })
  const f = safeJsonObj(r.filtersJson)
  filters.keyword = f.keyword || ''
  filters.range = f.startTime ? [new Date(f.startTime), new Date(f.endTime || Date.now())] : []
  result.value = null
}
function safeJson(s) { try { return JSON.parse(s || '[]') } catch (e) { return [] } }
function safeJsonObj(s) { try { return JSON.parse(s || '{}') } catch (e) { return {} } }
function payload() {
  const pad = n => String(n).padStart(2, '0')
  const day = d => `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}`
  const f = {}
  if (filters.range?.length === 2) { f.startTime = day(new Date(filters.range[0])); f.endTime = day(new Date(filters.range[1])) }
  if (filters.keyword) f.keyword = filters.keyword
  const p = {
    reportName: form.reportName || '临时统计报表', datasource: form.datasource,
    dimensionsJson: JSON.stringify(form.dimensions), metricsJson: JSON.stringify(form.metrics),
    filtersJson: JSON.stringify(f), chartType: form.chartType, description: form.description
  }
  if (form.id) p.id = form.id
  return p
}
async function loadDict() {
  try { dict.value = (await customReportApi.dictionary())?.data || dict.value } catch (e) {}
}
async function loadReports() {
  try { reports.value = (await customReportApi.list())?.data || [] } catch (e) { reports.value = [] }
}
async function run() {
  running.value = true
  try {
    result.value = (await customReportApi.run(payload()))?.data || null
    await nextTick(); renderChart()
    ElMessage.success('预览完成')
  } finally { running.value = false }
}
async function save() {
  if (!form.reportName) { ElMessage.warning('请填写报表名称'); return }
  saving.value = true
  try {
    const res = await customReportApi.save(payload())
    if (res?.data?.id) form.id = res.data.id
    ElMessage.success('已保存'); loadReports()
  } finally { saving.value = false }
}
async function remove(id) {
  try { await ElMessageBox.confirm('确认删除该自定义报表？', '提示', { type:'warning' }) } catch (e) { return }
  await customReportApi.remove(id)
  if (form.id === id) newReport()
  loadReports(); ElMessage.success('已删除')
}
async function download(format) {
  try {
    const blob = format === 'csv' ? await customReportApi.exportCsv(payload()) : await customReportApi.exportWord(payload())
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a'); a.href = url
    a.download = `${form.reportName || '自定义报表'}.${format}`
    document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url)
  } catch (e) {
    const data = e?.response?.data
    let msg = '导出失败'
    if (data instanceof Blob) { try { msg = JSON.parse(await data.text())?.message || msg } catch (_) {} }
    else if (data?.message) msg = data.message
    ElMessage.warning(msg)
  }
}
function renderChart() {
  if (!chartBox.value || !result.value) return
  chart?.dispose(); chart = echarts.init(chartBox.value)
  const cols = result.value.columns || []
  const rows = result.value.rows || []
  const cat = cols[0], val = cols.find(c => c !== cat) || cols[1]
  const data = rows.slice(0, 15).map(r => ({ name: String(r[cat] ?? '-'), value: Number(r[val] ?? 0) }))
  const base = { tooltip:{trigger:'axis'}, grid:{left:70,right:24,top:30,bottom:50} }
  if (form.chartType === 'line') chart.setOption({ ...base, xAxis:{type:'category',data:data.map(d=>d.name),axisLabel:{fontSize:12,rotate:30}}, yAxis:{type:'value',axisLabel:{fontSize:12}}, series:[{type:'line',smooth:true,data:data.map(d=>d.value),itemStyle:{color:'#409eff'},lineStyle:{width:3},symbolSize:8}] })
  else if (form.chartType === 'pie') chart.setOption({ tooltip:{trigger:'item'}, legend:{bottom:0,textStyle:{fontSize:12}}, series:[{type:'pie',radius:['40%','68%'],center:['50%','46%'],data,label:{formatter:'{b} {c}',fontSize:12}}] })
  else chart.setOption({ ...base, xAxis:{type:'category',data:data.map(d=>d.name),axisLabel:{fontSize:12,rotate:30}}, yAxis:{type:'value',axisLabel:{fontSize:12}}, series:[{type:'bar',data:data.map(d=>d.value),itemStyle:{color:'#409eff',borderRadius:[4,4,0,0]},barMaxWidth:42}] })
}
function onResize() { chart?.resize() }
onMounted(async () => { await loadDict(); await loadReports(); window.addEventListener('resize', onResize) })
onUnmounted(() => { window.removeEventListener('resize', onResize); chart?.dispose() })
</script>

<style scoped>
/* ===== 卡片头部 ===== */
.report-designer .card { padding: 20px 24px; }
.card-header { display: flex; align-items: center; gap: 12px; padding-bottom: 14px;
  border-bottom: 1px solid #ebeef5; margin-bottom: 20px; }
.card-title { display: flex; align-items: center; gap: 8px; font-size: 16px; font-weight: 600; color: #303133; }
.card-title .el-icon { color: #409eff; font-size: 18px; }
.header-hint { font-size: 12px; color: #909399; margin-left: auto; }
/* ===== 我的报表列表 ===== */
.list-card { min-height: 320px; display: flex; flex-direction: column; }
.saved-list { flex: 1; }
.saved-item { display: flex; align-items: center; gap: 12px; padding: 14px 12px;
  border-radius: 8px; cursor: pointer; transition: background .2s; margin-bottom: 4px; }
.saved-item:hover { background: #f5f7fa; }
.saved-item.active { background: #ecf5ff; box-shadow: inset 3px 0 0 #409eff; }
.saved-icon { width: 36px; height: 36px; border-radius: 8px; flex-shrink: 0;
  background: #ecf5ff; color: #409eff; display: flex; align-items: center; justify-content: center; font-size: 18px; }
.saved-info { flex: 1; min-width: 0; }
.saved-name { font-size: 14px; font-weight: 600; color: #303133; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.saved-meta { display: flex; align-items: center; gap: 8px; margin-top: 4px; font-size: 12px; color: #909399; }
.saved-del { opacity: 0; transition: opacity .2s; }
.saved-item:hover .saved-del { opacity: 1; }
/* ===== 表单 ===== */
.designer-form :deep(.el-form-item__label) { font-size: 14px; color: #606266; }
.designer-form :deep(.el-form-item) { margin-bottom: 20px; }
.filter-row { display: flex; gap: 12px; width: 100%; flex-wrap: wrap; }
.filter-range { width: 300px; max-width: 100%; }
.filter-kw { flex: 1; min-width: 220px; max-width: 420px; }
.chart-type-group :deep(.el-radio-button__inner) { padding: 10px 22px; font-size: 14px; }
.action-bar :deep(.el-form-item__content) { gap: 4px; }
.action-bar .el-divider--vertical { height: 20px; margin: 0 6px; }
/* ===== 预览 ===== */
.preview-card { margin-top: 16px; }
.elapsed { font-weight: 400; }
.chart { width: 100%; height: 380px; }
.preview-table { margin-top: 4px; width: 100%; }
@media (max-width: 767px) {
  .report-designer .card { padding: 14px 16px; }
  .filter-range, .filter-kw { width: 100%; min-width: 0; max-width: 100%; }
  .chart { height: 260px; }
  .header-hint { display: none; }
}
</style>
