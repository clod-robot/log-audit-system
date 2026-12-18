<template>
  <div class="page-container">
    <div class="search-bar">
      <el-form :inline="true" :model="query">
        <el-form-item label="规则名称">
          <el-input v-model="query.keyword" placeholder="规则名称/编码" clearable prefix-icon="Search" style="width:200px" />
        </el-form-item>
        <el-form-item label="规则分类">
          <el-select v-model="query.ruleCategory" placeholder="全部" clearable style="width:150px">
            <el-option v-for="c in categories" :key="c" :label="c" :value="c" />
          </el-select>
        </el-form-item>
        <el-form-item label="规则类型">
          <el-select v-model="query.ruleType" placeholder="全部" clearable style="width:150px">
            <el-option v-for="t in typeList" :key="t.v" :label="t.label" :value="t.v" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" icon="Search" @click="doSearch">查询</el-button>
          <el-button type="success" icon="Plus" @click="openAdd">新建规则</el-button>
          <el-button icon="Refresh" @click="reloadRules">重载引擎</el-button>
        </el-form-item>
      </el-form>
      <div class="rule-summary">
        <el-tag type="info" effect="plain">内置规则 {{ stats.builtin }} 条</el-tag>
        <el-tag type="success" effect="plain">已启用 {{ stats.enabled }} 条</el-tag>
        <el-tag type="warning" effect="plain">自定义规则 {{ stats.custom }} 条</el-tag>
      </div>
    </div>

    <div class="table-card">
      <el-table :data="tableData" border stripe size="small" style="width:100%" v-loading="loading">
        <el-table-column prop="ruleCode" label="规则编码" width="130" />
        <el-table-column prop="ruleName" label="规则名称" min-width="200" show-overflow-tooltip />
        <el-table-column prop="ruleCategory" label="分类" width="110">
          <template #default="{ row }"><el-tag size="small" effect="plain">{{ row.ruleCategory }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="ruleType" label="类型" width="100">
          <template #default="{ row }"><span>{{ typeText(row.ruleType) }}</span></template>
        </el-table-column>
        <el-table-column prop="threatLevel" label="威胁等级" width="90" align="center">
          <template #default="{ row }">
            <el-tag :class="'tag-level-' + row.threatLevel" size="small" effect="dark">{{ levelText(row.threatLevel) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="conditionExpr" label="检测条件" min-width="220" show-overflow-tooltip>
          <template #default="{ row }"><code class="expr-code">{{ row.conditionExpr }}</code></template>
        </el-table-column>
        <el-table-column prop="hitCount" label="命中次数" width="100" sortable />
        <el-table-column prop="builtin" label="来源" width="80" align="center">
          <template #default="{ row }"><el-tag :type="row.builtin ? 'info' : 'success'" size="small">{{ row.builtin ? '内置' : '自定义' }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="enabled" label="状态" width="90" align="center">
          <template #default="{ row }">
            <el-switch :model-value="row.enabled === 1" @change="v => toggleRule(row, v)" />
          </template>
        </el-table-column>
        <el-table-column label="操作" width="120" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" v-if="!row.builtin" @click="editRule(row)">编辑</el-button>
            <el-button link type="danger" size="small" v-if="!row.builtin" @click="deleteRule(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div class="pagination">
        <el-pagination v-model:current-page="page" v-model:page-size="size" :total="total"
          :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
          @current-change="loadRules" @size-change="loadRules" />
      </div>
    </div>

    <!-- 编辑/新增对话框 -->
    <el-dialog v-model="dialogVisible" :title="isEdit ? '编辑规则' : '新建自定义规则'" width="600px">
      <el-form :model="form" label-width="100px" :rules="formRules" ref="formRef">
        <el-form-item label="规则名称" prop="ruleName">
          <el-input v-model="form.ruleName" placeholder="输入规则名称" />
        </el-form-item>
        <el-form-item label="规则分类" prop="ruleCategory">
          <el-select v-model="form.ruleCategory" placeholder="选择分类" style="width:100%">
            <el-option v-for="c in categories" :key="c" :label="c" :value="c" />
          </el-select>
        </el-form-item>
        <el-form-item label="规则类型" prop="ruleType">
          <el-select v-model="form.ruleType" placeholder="选择类型" style="width:100%">
            <el-option v-for="t in typeList" :key="t.v" :label="t.label" :value="t.v" />
          </el-select>
        </el-form-item>
        <el-form-item label="威胁等级" prop="threatLevel">
          <el-select v-model="form.threatLevel" style="width:100%">
            <el-option v-for="l in levels" :key="l.v" :label="l.label" :value="l.v" />
          </el-select>
        </el-form-item>
        <el-form-item label="检测条件" prop="conditionExpr">
          <el-input v-model="form.conditionExpr" type="textarea" :rows="2" placeholder="正则表达式，如 (?i)fail.*password" />
        </el-form-item>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12">
            <el-form-item label="时间窗口(秒)">
              <el-input-number v-model="form.timeWindow" :min="1" :max="86400" style="width:100%" />
            </el-form-item>
          </el-col>
          <el-col :xs="24" :sm="12">
            <el-form-item label="触发阈值">
              <el-input-number v-model="form.threshold" :min="1" :max="1000000" style="width:100%" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="风险分值">
          <el-input-number v-model="form.riskScore" :min="0" :max="100" style="width:100%" />
        </el-form-item>
        <el-form-item label="规则描述">
          <el-input v-model="form.description" type="textarea" :rows="2" placeholder="规则说明" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" @click="saveRule">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { ruleApi } from '@/api'

const categories = ['暴力破解','C&C通信','账号异常','权限提升','数据外泄','网络攻击','恶意代码','数据库审计','合规基线','应用攻击']
const typeList = [{v:'simple',label:'单条匹配'},{v:'threshold',label:'阈值触发'},{v:'correlation',label:'事件关联'},{v:'aggregate',label:'聚合统计'}]
const levels = [{v:5,label:'严重(5级)'},{v:4,label:'高危(4级)'},{v:3,label:'中危(3级)'},{v:2,label:'低危(2级)'},{v:1,label:'信息(1级)'}]
const typeText = (t) => ({simple:'单条匹配',threshold:'阈值触发',correlation:'事件关联',aggregate:'聚合统计'}[t] || t)
const levelText = (l) => ({5:'严重',4:'高危',3:'中危',2:'低危',1:'信息'}[l] || '未知')

const query = reactive({ keyword:'', ruleCategory:'', ruleType:'' })
const page = ref(1), size = ref(20)
const total = ref(0)
const tableData = ref([])
const loading = ref(false)
const stats = reactive({ total:0, enabled:0, builtin:0, custom:0 })
const dialogVisible = ref(false), isEdit = ref(false), formRef = ref()
const emptyForm = { id:null, ruleName:'', ruleCategory:'', ruleType:'simple', threatLevel:3, riskScore:50, conditionExpr:'', timeWindow:300, threshold:10, description:'' }
const form = reactive({ ...emptyForm })
const formRules = {
  ruleName: [{ required:true, message:'请输入规则名称', trigger:'blur' }],
  ruleCategory: [{ required:true, message:'请选择分类', trigger:'change' }],
  ruleType: [{ required:true, message:'请选择规则类型', trigger:'change' }],
  conditionExpr: [{ required:true, message:'请输入检测条件', trigger:'blur' }]
}

async function loadRules() {
  loading.value = true
  try {
    const params = { page: page.value, size: size.value }
    if (query.keyword) params.keyword = query.keyword
    if (query.ruleCategory) params.category = query.ruleCategory
    if (query.ruleType) params.ruleType = query.ruleType
    const res = await ruleApi.page(params)
    const data = res?.data || {}
    tableData.value = data.list || []
    total.value = Number(data.total || 0)
  } catch (e) {
    tableData.value = []
    total.value = 0
  } finally {
    loading.value = false
  }
}

async function loadStats() {
  try {
    const res = await ruleApi.statistics()
    Object.assign(stats, res?.data || {})
  } catch (e) { /* ignore */ }
}

function doSearch() {
  if (page.value !== 1) {
    page.value = 1
  } else {
    loadRules()
  }
}
async function reloadRules() {
  try {
    const res = await ruleApi.reload()
    ElMessage.success(`规则已重载，引擎加载 ${res?.data ?? 0} 条`)
    await Promise.all([loadRules(), loadStats()])
  } catch (e) { /* ignore */ }
}
async function toggleRule(row, v) {
  const target = v ? 1 : 0
  try {
    await ruleApi.toggle(row.id, target)
    row.enabled = target
    ElMessage.success(v ? '规则已启用' : '规则已禁用')
    loadStats()
  } catch (e) { /* 失败保持原状态 */ }
}
function openAdd() {
  isEdit.value = false
  Object.assign(form, emptyForm)
  dialogVisible.value = true
}
function editRule(row) {
  isEdit.value = true
  Object.assign(form, {
    id: row.id, ruleName: row.ruleName, ruleCategory: row.ruleCategory,
    ruleType: row.ruleType, threatLevel: row.threatLevel,
    riskScore: row.riskScore ?? 50, conditionExpr: row.conditionExpr,
    timeWindow: row.timeWindow ?? 300, threshold: row.threshold ?? 10,
    description: row.description || ''
  })
  dialogVisible.value = true
}
function saveRule() {
  formRef.value.validate(async valid => {
    if (!valid) return
    try {
      await ruleApi.save({ ...form })
      dialogVisible.value = false
      ElMessage.success('规则保存成功')
      await Promise.all([loadRules(), loadStats()])
    } catch (e) { /* ignore */ }
  })
}
function deleteRule(row) {
  ElMessageBox.confirm(`确认删除规则「${row.ruleName}」？`, '提示', { type:'warning' }).then(async () => {
    try {
      await ruleApi.remove(row.id)
      ElMessage.success('删除成功')
      await Promise.all([loadRules(), loadStats()])
    } catch (e) { /* ignore */ }
  }).catch(() => {})
}
onMounted(() => { loadRules(); loadStats() })
</script>

<style scoped>
.rule-summary { display: flex; gap: 10px; margin-top: 12px; padding-top: 12px; border-top: 1px solid #ebeef5; }
.expr-code { font-family: monospace; font-size: 11px; color: #606266; background:#f5f7fa; padding:2px 6px; border-radius:3px; }
.pagination { display: flex; justify-content: flex-end; margin-top: 16px; }
</style>
