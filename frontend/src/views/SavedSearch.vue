<template>
  <div class="page-container">
    <div class="page-header">
      <h2>保存的检索 / 定时检索</h2>
      <el-button @click="$router.push('/logs')">返回日志检索</el-button>
    </div>

    <el-tabs v-model="activeTab" @tab-change="load">
      <el-tab-pane label="保存的检索" name="saved">
        <div class="toolbar">
          <el-button type="primary" @click="openSavedDialog">新建保存检索</el-button>
          <el-button @click="loadSaved">刷新</el-button>
        </div>
        <el-table :data="savedList" v-loading="loading" border stripe size="small" style="width:100%">
          <el-table-column prop="id" label="ID" width="150" show-overflow-tooltip />
          <el-table-column prop="name" label="名称" width="180" show-overflow-tooltip />
          <el-table-column prop="pipeQuery" label="管道语句" min-width="300" show-overflow-tooltip />
          <el-table-column prop="createdBy" label="创建人" width="100" />
          <el-table-column prop="createTime" label="创建时间" width="160" />
          <el-table-column label="操作" width="220" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" @click="runSaved(row)">执行</el-button>
              <el-button link @click="renameSaved(row)">改名</el-button>
              <el-button link type="danger" @click="deleteSaved(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
        <el-pagination v-model:current-page="savedPage" :page-size="20" :total="savedTotal"
                       layout="total, prev, pager, next" @current-change="loadSaved" />
      </el-tab-pane>

      <el-tab-pane label="定时检索" name="scheduled">
        <div class="toolbar">
          <el-button type="primary" @click="openScheduledDialog">新建定时任务</el-button>
          <el-button @click="loadScheduled">刷新</el-button>
        </div>
        <el-table :data="scheduledList" v-loading="loading" border stripe size="small" style="width:100%">
          <el-table-column prop="name" label="任务名称" width="180" show-overflow-tooltip />
          <el-table-column prop="cron" label="cron" width="140" />
          <el-table-column prop="notifyMode" label="命中动作" width="100" />
          <el-table-column prop="enabled" label="状态" width="80">
            <template #default="{ row }">
              <el-tag :type="row.enabled === 1 ? 'success' : 'info'" size="small">
                {{ row.enabled === 1 ? '启用' : '停用' }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="nextRunAt" label="下次执行" width="160" />
          <el-table-column prop="lastRunAt" label="最近执行" width="160" />
          <el-table-column label="操作" width="240" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" @click="toggleScheduled(row)">{{ row.enabled === 1 ? '停用' : '启用' }}</el-button>
              <el-button link @click="openRuns(row)">执行历史</el-button>
              <el-button link type="danger" @click="deleteScheduled(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
        <el-pagination v-model:current-page="schedPage" :page-size="20" :total="schedTotal"
                       layout="total, prev, pager, next" @current-change="loadScheduled" />
      </el-tab-pane>
    </el-tabs>

    <el-dialog v-model="savedDialog" title="新建保存检索" width="640px">
      <el-form label-width="90px">
        <el-form-item label="名称"><el-input v-model="savedForm.name" placeholder="例如：高危源IP TOP10" /></el-form-item>
        <el-form-item label="管道语句">
          <el-input v-model="savedForm.pipe" type="textarea" :rows="4" spellcheck="false"
                    placeholder="search threatLevel>=4 | stats count by sourceIp | sort count desc | head 10" />
        </el-form-item>
        <el-form-item label="基础条件">
          <el-input v-model="savedForm.queryJson" type="textarea" :rows="2" placeholder='{}（可选，如 {"keyword":"admin"}）' />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="savedDialog = false">取消</el-button>
        <el-button type="primary" :loading="loading" @click="submitSaved">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="schedDialog" title="新建定时检索" width="520px">
      <el-form label-width="90px">
        <el-form-item label="保存检索">
          <el-select v-model="schedForm.savedId" placeholder="选择保存的检索" style="width:100%">
            <el-option v-for="s in savedList" :key="s.id" :label="s.name" :value="String(s.id)" />
          </el-select>
        </el-form-item>
        <el-form-item label="任务名称"><el-input v-model="schedForm.name" /></el-form-item>
        <el-form-item label="cron">
          <el-input v-model="schedForm.cron" placeholder="0 */5 * * * ?（每5分钟）" />
        </el-form-item>
        <el-form-item label="命中动作">
          <el-select v-model="schedForm.notifyMode" style="width:100%">
            <el-option label="仅留痕" value="NONE" />
            <el-option label="生成告警（同日仅一次）" value="ALERT" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="schedDialog = false">取消</el-button>
        <el-button type="primary" :loading="loading" @click="submitScheduled">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="runDialog" title="执行结果" width="800px">
      <pre class="json-box">{{ JSON.stringify(runResult, null, 2) }}</pre>
    </el-dialog>

    <el-dialog v-model="runsDialog" title="执行历史" width="800px">
      <el-table :data="runs" border stripe size="small" style="width:100%">
        <el-table-column prop="startedAt" label="开始" width="160" />
        <el-table-column prop="finishedAt" label="结束" width="160" />
        <el-table-column prop="hitCount" label="命中数" width="80" />
        <el-table-column prop="status" label="状态" width="90" />
        <el-table-column prop="alertId" label="告警ID" width="150" />
        <el-table-column prop="errorMsg" label="错误" min-width="200" show-overflow-tooltip />
      </el-table>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { savedSearchApi, scheduledSearchApi } from '@/api'

const activeTab = ref('saved')
const loading = ref(false)
const savedList = ref([]), savedTotal = ref(0), savedPage = ref(1)
const scheduledList = ref([]), schedTotal = ref(0), schedPage = ref(1)
const savedDialog = ref(false), schedDialog = ref(false)
const runDialog = ref(false), runResult = ref(null)
const runsDialog = ref(false), runs = ref([])
const savedForm = reactive({ name: '', pipe: '', queryJson: '{}' })
const schedForm = reactive({ savedId: '', name: '', cron: '0 */5 * * * ?', notifyMode: 'NONE' })

async function loadSaved() {
  loading.value = true
  try {
    const res = await savedSearchApi.list(savedPage.value, 20)
    savedList.value = res?.data?.list || []
    savedTotal.value = Number(res?.data?.total || 0)
  } finally { loading.value = false }
}
async function loadScheduled() {
  loading.value = true
  try {
    const res = await scheduledSearchApi.list(schedPage.value, 20)
    scheduledList.value = res?.data?.list || []
    schedTotal.value = Number(res?.data?.total || 0)
  } finally { loading.value = false }
}
function load() { activeTab.value === 'saved' ? loadSaved() : loadScheduled() }
onMounted(load)

function openSavedDialog() {
  Object.assign(savedForm, { name: '', pipe: 'search threatLevel>=4 | stats count by sourceIp | head 10', queryJson: '{}' })
  savedDialog.value = true
}
async function submitSaved() {
  loading.value = true
  try {
    await savedSearchApi.create({ name: savedForm.name, pipe: savedForm.pipe, queryJson: savedForm.queryJson })
    savedDialog.value = false
    ElMessage.success('已保存')
    await loadSaved()
  } catch (e) { ElMessage.error(e?.response?.data?.message || e?.message || '保存失败') }
  finally { loading.value = false }
}
async function runSaved(row) {
  const res = await savedSearchApi.run(row.id)
  runResult.value = res?.data
  runDialog.value = true
}
async function renameSaved(row) {
  try {
    const { value } = await ElMessageBox.prompt('新名称', '改名', { inputValue: row.name })
    await savedSearchApi.rename(row.id, value)
    ElMessage.success('已改名')
    await loadSaved()
  } catch (e) { if (e?.message) ElMessage.error(e.message) }
}
async function deleteSaved(row) {
  try {
    await ElMessageBox.confirm(`确认删除「${row.name}」？`, '删除', { type: 'warning' })
    await savedSearchApi.remove(row.id)
    ElMessage.success('已删除')
    await loadSaved()
  } catch (e) { /* cancel */ }
}

function openScheduledDialog() {
  Object.assign(schedForm, { savedId: savedList.value[0] ? String(savedList.value[0].id) : '', name: '', cron: '0 */5 * * * ?', notifyMode: 'NONE' })
  schedDialog.value = true
}
async function submitScheduled() {
  loading.value = true
  try {
    await scheduledSearchApi.create({
      savedId: schedForm.savedId, name: schedForm.name, cron: schedForm.cron,
      notifyMode: schedForm.notifyMode, enabled: 1
    })
    schedDialog.value = false
    ElMessage.success('已创建')
    await loadScheduled()
  } catch (e) { ElMessage.error(e?.response?.data?.message || e?.message || '创建失败') }
  finally { loading.value = false }
}
async function toggleScheduled(row) {
  await scheduledSearchApi.toggle(row.id, row.enabled === 1 ? 0 : 1)
  ElMessage.success('已更新')
  await loadScheduled()
}
async function deleteScheduled(row) {
  try {
    await ElMessageBox.confirm(`确认删除「${row.name}」？`, '删除', { type: 'warning' })
    await scheduledSearchApi.remove(row.id)
    ElMessage.success('已删除')
    await loadScheduled()
  } catch (e) { /* cancel */ }
}
async function openRuns(row) {
  const res = await scheduledSearchApi.runs(row.id, 1, 50)
  runs.value = res?.data?.list || []
  runsDialog.value = true
}
</script>

<style scoped>
.page-header { display:flex; justify-content:space-between; align-items:center; margin-bottom:12px; }
.toolbar { display:flex; gap:8px; margin-bottom:10px; }
.json-box { max-height:420px; overflow:auto; background:#f6f8fa; padding:12px; font-size:12px; }
</style>
