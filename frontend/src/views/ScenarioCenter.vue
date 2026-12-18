<template>
  <div class="page-container">
    <div class="search-bar">
      <el-form :inline="true" :model="query">
        <el-form-item label="场景大类">
          <el-select v-model="query.category" placeholder="全部" clearable style="width:150px">
            <el-option v-for="c in categories" :key="c" :label="c" :value="c" />
          </el-select>
        </el-form-item>
        <el-form-item label="关键词">
          <el-input v-model="query.keyword" placeholder="场景名称/编码/说明" clearable style="width:200px" />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" icon="Search" @click="loadScenarios">查询</el-button>
          <el-button icon="Refresh" @click="reloadScenarios">重载场景</el-button>
        </el-form-item>
      </el-form>
      <div class="rule-summary">
        <el-tag effect="plain">预置场景 {{ overview.total }} 个（启用 {{ overview.enabled }}）</el-tag>
        <el-tag type="success" effect="plain">CIS 最佳实践规则 {{ overview.cisRules }} 条</el-tag>
        <el-tag type="warning" effect="plain">设备异常规则 {{ overview.opsRules }} 条</el-tag>
        <el-tag type="info" effect="plain">关联内置规则 {{ overview.builtinRules }} 条</el-tag>
      </div>
    </div>

    <!-- 五大类总览卡片 -->
    <div class="scenario-cat-row">
      <div v-for="(c, name) in overview.categories" :key="name" class="scenario-cat-card"
           :class="{ active: query.category === name }" @click="pickCategory(name)">
        <div class="cat-name">{{ name }}</div>
        <div class="cat-num">{{ c.total }}</div>
        <div class="cat-sub">启用 {{ c.enabled }} · 规则 {{ c.rules }} 条</div>
      </div>
    </div>

    <el-tabs v-model="activeTab" class="table-card">
      <el-tab-pane label="安全分析场景" name="scenarios">
        <el-table :data="tableData" border stripe size="small" style="width:100%" v-loading="loading">
          <el-table-column prop="scenarioCode" label="编码" width="130" />
          <el-table-column prop="scenarioName" label="场景名称" min-width="180" show-overflow-tooltip />
          <el-table-column prop="category" label="大类" width="100" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="catColor(row.category)" effect="dark">{{ row.category }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="description" label="场景说明" min-width="220" show-overflow-tooltip />
          <el-table-column prop="attackChain" label="攻击链路" min-width="240" show-overflow-tooltip />
          <el-table-column label="映射规则" width="90" align="center">
            <template #default="{ row }">{{ ruleCount(row.ruleCodes) }} 条</template>
          </el-table-column>
          <el-table-column prop="enabled" label="状态" width="90" align="center">
            <template #default="{ row }">
              <el-switch :model-value="row.enabled === 1" @change="v => toggleScenario(row, v)" />
            </template>
          </el-table-column>
        </el-table>
        <div class="pagination">
          <el-pagination v-model:current-page="page" v-model:page-size="size" :total="total"
            :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
            @current-change="loadScenarios" @size-change="loadScenarios" />
        </div>
      </el-tab-pane>

      <el-tab-pane :label="`CIS 最佳实践规则（${cisTotal}）`" name="cis">
        <el-table :data="cisData" border stripe size="small" style="width:100%" v-loading="cisLoading">
          <el-table-column prop="ruleCode" label="规则编码" width="120" />
          <el-table-column prop="ruleName" label="监控项" min-width="260" show-overflow-tooltip />
          <el-table-column prop="threatLevel" label="威胁等级" width="90" align="center">
            <template #default="{ row }">
              <el-tag :class="'tag-level-' + row.threatLevel" size="small" effect="dark">{{ levelText(row.threatLevel) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="conditionExpr" label="检测条件" min-width="260" show-overflow-tooltip>
            <template #default="{ row }"><code class="expr-code">{{ row.conditionExpr }}</code></template>
          </el-table-column>
          <el-table-column prop="hitCount" label="命中次数" width="100" sortable />
          <el-table-column prop="enabled" label="状态" width="90" align="center">
            <template #default="{ row }">
              <el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? '启用' : '停用' }}</el-tag>
            </template>
          </el-table-column>
        </el-table>
        <div class="pagination">
          <el-pagination v-model:current-page="cisPage" v-model:page-size="cisSize" :total="cisTotal"
            :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
            @current-change="loadCis" @size-change="loadCis" />
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { scenarioApi } from '@/api'

const categories = ['非法访问', '可疑入侵', '病毒爆发', '设备异常', '弱点攻击']
const query = reactive({ category: '', keyword: '' })
const tableData = ref([])
const total = ref(0)
const page = ref(1)
const size = ref(20)
const loading = ref(false)
const overview = ref({ total: 0, enabled: 0, categories: {}, cisRules: 0, opsRules: 0, builtinRules: 0 })
const activeTab = ref('scenarios')
const cisData = ref([])
const cisTotal = ref(0)
const cisPage = ref(1)
const cisSize = ref(20)
const cisLoading = ref(false)

const catColor = (c) => ({ 非法访问: 'warning', 可疑入侵: 'danger', 病毒爆发: 'danger', 设备异常: 'info', 弱点攻击: 'primary' }[c] || 'info')
const levelText = (l) => ({ 5: '严重', 4: '高危', 3: '中危', 2: '低危', 1: '提示' }[l] || l)
const ruleCount = (codes) => codes ? codes.split(',').filter(Boolean).length : 0

function pickCategory(name) {
  query.category = query.category === name ? '' : name
  page.value = 1
  loadScenarios()
}

async function loadOverview() {
  try {
    const { data } = await scenarioApi.overview()
    if (data?.code === 200) overview.value = data.data
  } catch (e) { /* 静默 */ }
}

async function loadScenarios() {
  loading.value = true
  try {
    const { data } = await scenarioApi.list({ ...query, page: page.value, size: size.value })
    if (data?.code === 200) {
      tableData.value = data.data.list
      total.value = data.data.total
    }
  } finally {
    loading.value = false
  }
}

async function loadCis() {
  cisLoading.value = true
  try {
    const { data } = await scenarioApi.cisRules({ page: cisPage.value, size: cisSize.value })
    if (data?.code === 200) {
      cisData.value = data.data.list
      cisTotal.value = data.data.total
    }
  } finally {
    cisLoading.value = false
  }
}

async function toggleScenario(row, v) {
  try {
    await ElMessageBox.confirm(
      `场景「${row.scenarioName}」${v ? '启用' : '停用'}将联动${v ? '启用' : '停用'}其映射的 ${ruleCount(row.ruleCodes)} 条检测规则，是否继续？`,
      '场景启停确认', { type: 'warning' })
  } catch (e) { return }
  const { data } = await scenarioApi.toggle(row.scenarioCode, v ? 1 : 0)
  if (data?.code === 200) {
    ElMessage.success('已更新并重载规则引擎')
    row.enabled = v ? 1 : 0
    loadOverview()
  } else {
    ElMessage.error(data?.msg || '操作失败')
    loadScenarios()
  }
}

async function reloadScenarios() {
  const { data } = await scenarioApi.reload()
  if (data?.code === 200) {
    ElMessage.success('预置场景与 CIS 规则已重新加载（幂等）')
    await Promise.all([loadOverview(), loadScenarios(), loadCis()])
  } else {
    ElMessage.error(data?.msg || '重载失败')
  }
}

onMounted(() => { loadOverview(); loadScenarios(); loadCis() })
</script>

<style scoped>
.scenario-cat-row { display: flex; gap: 12px; margin-bottom: 14px; flex-wrap: wrap; }
.scenario-cat-card { flex: 1; min-width: 150px; background: var(--el-bg-color); border: 1px solid var(--el-border-color-light);
  border-radius: 8px; padding: 12px 16px; cursor: pointer; transition: all .2s; }
.scenario-cat-card:hover { box-shadow: var(--el-box-shadow-light); }
.scenario-cat-card.active { border-color: var(--el-color-primary); background: var(--el-color-primary-light-9); }
.cat-name { font-size: 13px; color: var(--el-text-color-secondary); }
.cat-num { font-size: 24px; font-weight: 700; color: var(--el-text-color-primary); margin: 4px 0; }
.cat-sub { font-size: 12px; color: var(--el-text-color-secondary); }
</style>
