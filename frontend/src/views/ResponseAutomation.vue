<template>
  <div class="page-container">
    <div class="search-bar">
      <el-tag effect="plain">联动动作 {{ summary.actions }} 个（启用 {{ summary.enabledActions }}）</el-tag>
      <el-tag type="success" effect="plain" style="margin-left:8px">自动策略 {{ summary.autoRules }} 条</el-tag>
      <el-tag type="warning" effect="plain" style="margin-left:8px">执行 {{ summary.executions }} 次</el-tag>
      <el-tag type="danger" effect="plain" style="margin-left:8px">失败 {{ summary.failures }} 次</el-tag>
    </div>

    <el-tabs v-model="activeTab" class="table-card">
      <el-tab-pane label="联动动作" name="actions">
        <el-table :data="actions" border stripe size="small" style="width:100%">
          <el-table-column prop="actionName" label="动作名称" width="170" />
          <el-table-column prop="targetType" label="目标设备" width="110" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="targetTag(row.targetType)" effect="dark">{{ targetText(row.targetType) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="url" label="API 地址" min-width="220" show-overflow-tooltip />
          <el-table-column prop="method" label="方法" width="70" align="center" />
          <el-table-column prop="bodyTemplate" label="请求体模板" min-width="220" show-overflow-tooltip />
          <el-table-column prop="timeoutMs" label="超时(ms)" width="90" align="center" />
          <el-table-column prop="enabled" label="状态" width="90" align="center">
            <template #default="{ row }">
              <el-switch :model-value="row.enabled === 1" @change="v => toggleAction(row, v)" />
            </template>
          </el-table-column>
          <el-table-column label="操作" width="160" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="testAction(row)">测试</el-button>
              <el-button link type="info" size="small" @click="editAction(row)">编辑</el-button>
            </template>
          </el-table-column>
        </el-table>
        <div class="form-hint">模板变量：${sourceIp}、${destIp}、${userName}、${threatLevel}、${riskScore}、${alertTitle}、${eventId} 等；变量值经 JSON 转义后注入，防止 payload 注入。</div>
      </el-tab-pane>

      <el-tab-pane label="联动策略" name="rules">
        <el-table :data="rules" border stripe size="small" style="width:100%">
          <el-table-column prop="ruleName" label="策略名称" width="190" />
          <el-table-column prop="minLevel" label="最低等级" width="100" align="center">
            <template #default="{ row }">
              <el-tag :class="'tag-level-' + row.minLevel" size="small" effect="dark">{{ levelText(row.minLevel) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="alertType" label="事件类型" width="150" show-overflow-tooltip>
            <template #default="{ row }">{{ row.alertType || '全部类型' }}</template>
          </el-table-column>
          <el-table-column label="动作" min-width="200" show-overflow-tooltip>
            <template #default="{ row }">{{ actionNames(row.actionIds) }}</template>
          </el-table-column>
          <el-table-column prop="autoExecute" label="自动" width="80" align="center">
            <template #default="{ row }">
              <el-tag :type="row.autoExecute ? 'success' : 'info'" size="small">{{ row.autoExecute ? '是' : '手动' }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="delaySeconds" label="延迟(秒)" width="90" align="center" />
          <el-table-column prop="enabled" label="状态" width="90" align="center">
            <template #default="{ row }">
              <el-switch :model-value="row.enabled === 1" @change="v => toggleRule(row, v)" />
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="执行记录" name="executions">
        <el-form :inline="true" class="tab-filter">
          <el-form-item label="结果">
            <el-select v-model="eQuery.status" placeholder="全部" clearable style="width:120px" @change="loadExecutions">
              <el-option label="成功" :value="1" />
              <el-option label="失败" :value="0" />
            </el-select>
          </el-form-item>
          <el-form-item label="触发方式">
            <el-select v-model="eQuery.triggerType" placeholder="全部" clearable style="width:120px" @change="loadExecutions">
              <el-option label="自动" value="AUTO" />
              <el-option label="手动" value="MANUAL" />
              <el-option label="测试" value="TEST" />
            </el-select>
          </el-form-item>
          <el-form-item><el-button icon="Refresh" @click="loadExecutions">刷新</el-button></el-form-item>
        </el-form>
        <el-table :data="executions" border stripe size="small" style="width:100%" v-loading="eLoading">
          <el-table-column prop="actionName" label="动作" width="160" show-overflow-tooltip />
          <el-table-column prop="triggerType" label="触发" width="90" align="center">
            <template #default="{ row }">{{ triggerText(row.triggerType) }}</template>
          </el-table-column>
          <el-table-column prop="status" label="结果" width="90" align="center">
            <template #default="{ row }">
              <el-tag :type="row.status ? 'success' : 'danger'" size="small">{{ row.status ? '成功' : '失败' }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="httpCode" label="HTTP" width="80" align="center" />
          <el-table-column prop="durationMs" label="耗时(ms)" width="90" align="center" />
          <el-table-column prop="errorMsg" label="错误" min-width="180" show-overflow-tooltip />
          <el-table-column prop="createTime" label="时间" width="160" show-overflow-tooltip />
          <el-table-column label="详情" width="80" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="showExec(row)">查看</el-button>
            </template>
          </el-table-column>
        </el-table>
        <div class="pagination">
          <el-pagination v-model:current-page="ePage" v-model:page-size="eSize" :total="eTotal"
            :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
            @current-change="loadExecutions" @size-change="loadExecutions" />
        </div>
      </el-tab-pane>
    </el-tabs>

    <el-dialog v-model="actionDialog" :title="actionForm.id ? '编辑联动动作' : '新建联动动作'" width="700px">
      <el-form :model="actionForm" label-width="100px">
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12">
            <el-form-item label="动作名称"><el-input v-model="actionForm.actionName" /></el-form-item>
          </el-col>
          <el-col :xs="24" :sm="12">
            <el-form-item label="目标设备">
              <el-select v-model="actionForm.targetType" style="width:100%">
                <el-option label="防火墙" value="FIREWALL" />
                <el-option label="EDR" value="EDR" />
                <el-option label="Webhook" value="WEBHOOK" />
                <el-option label="其他" value="OTHER" />
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="API 地址"><el-input v-model="actionForm.url" placeholder="https://firewall.example.com/api/block" /></el-form-item>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="8">
            <el-form-item label="HTTP 方法">
              <el-select v-model="actionForm.method" style="width:100%">
                <el-option label="POST" value="POST" /><el-option label="PUT" value="PUT" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :xs="24" :sm="8">
            <el-form-item label="超时(ms)"><el-input-number v-model="actionForm.timeoutMs" :min="500" :max="30000" style="width:100%" /></el-form-item>
          </el-col>
          <el-col :xs="24" :sm="8">
            <el-form-item label="Bearer令牌"><el-input v-model="actionForm.authToken" placeholder="可选" /></el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="请求头JSON"><el-input v-model="actionForm.headersJson" type="textarea" :rows="2" placeholder='{"X-Tenant":"audit"}' /></el-form-item>
        <el-form-item label="请求体模板">
          <el-input v-model="actionForm.bodyTemplate" type="textarea" :rows="4"
                    placeholder='{"ip":"${sourceIp}","user":"${userName}","action":"block"}' />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="actionDialog = false">取消</el-button>
        <el-button type="primary" @click="saveAction">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="execDialog" title="联动执行详情" width="700px">
      <el-descriptions v-if="execRow" :column="2" border size="small" style="margin-bottom:12px">
        <el-descriptions-item label="动作">{{ execRow.actionName }}</el-descriptions-item>
        <el-descriptions-item label="触发">{{ triggerText(execRow.triggerType) }}</el-descriptions-item>
        <el-descriptions-item label="结果">{{ execRow.status ? '成功' : '失败' }}</el-descriptions-item>
        <el-descriptions-item label="HTTP">{{ execRow.httpCode }}</el-descriptions-item>
        <el-descriptions-item label="耗时">{{ execRow.durationMs }} ms</el-descriptions-item>
        <el-descriptions-item label="错误">{{ execRow.errorMsg || '-' }}</el-descriptions-item>
      </el-descriptions>
      <div class="raw-title">请求体</div><pre class="raw-box">{{ execRow?.requestBody }}</pre>
      <div class="raw-title">响应摘要</div><pre class="raw-box">{{ execRow?.responseBody }}</pre>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { responseApi } from '@/api'

const activeTab = ref('actions')
const summary = ref({ actions: 0, enabledActions: 0, rules: 0, autoRules: 0, executions: 0, failures: 0 })
const actions = ref([])
const rules = ref([])
const actionDialog = ref(false)
const actionForm = reactive({ id: null, actionName: '', targetType: 'FIREWALL', url: '', method: 'POST',
  headersJson: '', bodyTemplate: '', authToken: '', timeoutMs: 5000, remark: '' })
const eQuery = reactive({ status: null, triggerType: '' })
const executions = ref([])
const eTotal = ref(0)
const ePage = ref(1)
const eSize = ref(20)
const eLoading = ref(false)
const execDialog = ref(false)
const execRow = ref(null)

const levelText = (l) => ({ 5: '严重', 4: '高危', 3: '中危', 2: '低危', 1: '提示' }[l] || l)
const targetText = (t) => ({ FIREWALL: '防火墙', EDR: 'EDR', WEBHOOK: 'Webhook', OTHER: '其他' }[t] || t)
const targetTag = (t) => ({ FIREWALL: 'danger', EDR: 'warning', WEBHOOK: 'success', OTHER: 'info' }[t] || 'info')
const triggerText = (t) => ({ AUTO: '自动', MANUAL: '手动', TEST: '测试' }[t] || t)
const actionNames = (ids) => !ids ? '-' : ids.split(',').map(id => actions.value.find(a => String(a.id) === id.trim())?.actionName || `动作#${id}`).join('、')

async function loadSummary() {
  const { data } = await responseApi.summary()
  if (data?.code === 200) summary.value = data.data
}
async function loadConfig() {
  const [a, r] = await Promise.all([responseApi.actions(), responseApi.rules()])
  if (a.data?.code === 200) actions.value = a.data.data
  if (r.data?.code === 200) rules.value = r.data.data
}
async function loadExecutions() {
  eLoading.value = true
  try {
    const { data } = await responseApi.executions({ ...eQuery, page: ePage.value, size: eSize.value })
    if (data?.code === 200) { executions.value = data.data.list; eTotal.value = data.data.total }
  } finally { eLoading.value = false }
}
async function toggleAction(row, v) {
  const { data } = await responseApi.toggleAction(row.id, v ? 1 : 0)
  if (data?.code === 200) row.enabled = v ? 1 : 0
  else ElMessage.error(data?.msg || '操作失败')
}
async function toggleRule(row, v) {
  const { data } = await responseApi.toggleRule(row.id, v ? 1 : 0)
  if (data?.code === 200) row.enabled = v ? 1 : 0
  else ElMessage.error(data?.msg || '操作失败')
}
async function testAction(row) {
  const { data } = await responseApi.testAction(row.id)
  if (data?.code === 200) {
    ElMessage[data.data.status ? 'success' : 'warning'](data.data.status
      ? `测试成功（HTTP ${data.data.httpCode}，${data.data.durationMs}ms）`
      : `测试失败：${data.data.errorMsg || '请检查地址与网络'}`)
    loadExecutions(); loadSummary()
  } else ElMessage.error(data?.msg || '测试失败')
}
function editAction(row) {
  Object.assign(actionForm, { id: row.id, actionName: row.actionName, targetType: row.targetType,
    url: row.url, method: row.method, headersJson: row.headersJson || '',
    bodyTemplate: row.bodyTemplate || '', authToken: row.authToken || '',
    timeoutMs: row.timeoutMs || 5000, remark: row.remark || '' })
  actionDialog.value = true
}
async function saveAction() {
  const { data } = await responseApi.saveAction({ ...actionForm })
  if (data?.code === 200) { ElMessage.success('动作已保存'); actionDialog.value = false; loadConfig(); loadSummary() }
  else ElMessage.error(data?.msg || '保存失败')
}
function showExec(row) { execRow.value = row; execDialog.value = true }
onMounted(() => { loadSummary(); loadConfig(); loadExecutions() })
</script>

<style scoped>
.tab-filter { margin-bottom: 8px; }
.form-hint { margin-top: 12px; font-size: 12px; color: var(--el-text-color-secondary); line-height: 1.7; }
.raw-title { font-size: 13px; font-weight: 600; margin: 10px 0 6px; }
.raw-box { white-space: pre-wrap; word-break: break-all; background: var(--el-fill-color-lighter);
  color: var(--el-text-color-regular); border-radius: 6px; padding: 12px; font-size: 12px;
  line-height: 1.6; max-height: 240px; overflow: auto; margin: 0; font-family: Consolas, Monaco, monospace; }
</style>
