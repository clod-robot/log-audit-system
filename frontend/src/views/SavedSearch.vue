<template>
  <div class="page-container">
    <div class="page-header">
      <h2>保存的检索 / 定时检索</h2>
      <el-button @click="$router.push('/logs')">返回日志检索</el-button>
    </div>

    <el-tabs v-model="activeTab" @tab-change="load">
      <el-tab-pane label="保存的检索" name="saved">
        <div class="toolbar">
          <el-tooltip v-if="isAdminRole" :content="createDenyReason" :disabled="!createDenyReason" placement="top">
            <span>
              <el-button type="primary" :disabled="!!createDenyReason" @click="openSavedDialog">新建保存检索</el-button>
            </span>
          </el-tooltip>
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
              <el-tooltip v-if="isAdminRole" :content="writeDenyReason(row)" :disabled="!writeDenyReason(row)" placement="top">
                <span>
                  <el-button link :disabled="!!writeDenyReason(row)" @click="renameSaved(row)">改名</el-button>
                </span>
              </el-tooltip>
              <el-tooltip v-if="isAdminRole" :content="writeDenyReason(row)" :disabled="!writeDenyReason(row)" placement="top">
                <span>
                  <el-button link type="danger" :disabled="!!writeDenyReason(row)" @click="deleteSaved(row)">删除</el-button>
                </span>
              </el-tooltip>
            </template>
          </el-table-column>
        </el-table>
        <el-pagination v-model:current-page="savedPage" :page-size="20" :total="savedTotal"
                       layout="total, prev, pager, next" @current-change="loadSaved" />
      </el-tab-pane>

      <el-tab-pane label="定时检索" name="scheduled">
        <div class="toolbar">
          <el-tooltip v-if="isAdminRole" :content="createDenyReason" :disabled="!createDenyReason" placement="top">
            <span>
              <el-button type="primary" :disabled="!!createDenyReason" @click="openScheduledDialog">新建定时任务</el-button>
            </span>
          </el-tooltip>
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
              <el-tooltip v-if="isAdminRole" :content="writeDenyReason(row)" :disabled="!writeDenyReason(row)" placement="top">
                <span>
                  <el-button link type="primary" :disabled="!!writeDenyReason(row)" @click="toggleScheduled(row)">
                    {{ row.enabled === 1 ? '停用' : '启用' }}
                  </el-button>
                </span>
              </el-tooltip>
              <el-button link @click="openRuns(row)">执行历史</el-button>
              <el-tooltip v-if="isAdminRole" :content="writeDenyReason(row)" :disabled="!writeDenyReason(row)" placement="top">
                <span>
                  <el-button link type="danger" :disabled="!!writeDenyReason(row)" @click="deleteScheduled(row)">删除</el-button>
                </span>
              </el-tooltip>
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
        <el-form-item label="保存检索" required>
          <el-select v-model="schedForm.savedId" placeholder="请选择保存的检索" style="width:100%"
                     :loading="savedOptionsLoading" filterable no-data-text="暂无保存的检索">
            <el-option v-for="s in allSavedOptions" :key="s.id" :label="s.name" :value="String(s.id)" />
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
        <el-button type="primary" :loading="loading" :disabled="!schedForm.savedId" @click="submitScheduled">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="runDialog" :title="runTargetName ? `执行结果 - ${runTargetName}` : '执行结果'" width="900px">
      <div v-loading="runLoading" class="run-body">
        <el-alert v-if="runError" type="error" :closable="false" show-icon title="执行失败" :description="runError" />
        <template v-else-if="runResult">
          <div class="run-meta">
            <el-tag size="small" effect="plain">引擎：{{ runResult.engine || '-' }}</el-tag>
            <el-tag size="small" effect="plain">模式：{{ runResult.mode || '-' }}</el-tag>
            <el-tag size="small" effect="plain">耗时：{{ runResult.elapsedMs ?? 0 }} ms</el-tag>
            <el-tag size="small" effect="plain">命中：{{ runHitCount }}</el-tag>
            <el-tag v-if="runResult.truncated" size="small" type="warning" effect="plain">结果已截断</el-tag>
          </div>
          <el-table :data="runRows" border stripe size="small" max-height="420" style="width:100%">
            <el-table-column v-for="col in runColumns" :key="col" :prop="col" :label="col" show-overflow-tooltip />
          </el-table>
        </template>
      </div>
      <template #footer>
        <el-button :disabled="!runResult || !!runError" @click="copyRunResult">复制结果</el-button>
        <el-button type="primary" :disabled="!runRows.length" @click="exportRunCsv">导出 CSV</el-button>
        <el-button @click="runDialog = false">关闭</el-button>
      </template>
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
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { savedSearchApi, scheduledSearchApi } from '@/api'
import { permStore } from '@/utils/permission'
import { downloadCsv } from '@/utils/csv'

const activeTab = ref('saved')
const loading = ref(false)
const savedList = ref([]), savedTotal = ref(0), savedPage = ref(1)
const scheduledList = ref([]), schedTotal = ref(0), schedPage = ref(1)
const savedDialog = ref(false), schedDialog = ref(false)
const runDialog = ref(false), runResult = ref(null), runError = ref(''), runLoading = ref(false), runTargetName = ref('')
const runsDialog = ref(false), runs = ref([])
const savedForm = reactive({ name: '', pipe: '', queryJson: '{}' })
const schedForm = reactive({ savedId: '', name: '', cron: '0 */5 * * * ?', notifyMode: 'NONE' })
const allSavedOptions = ref([]), savedOptionsLoading = ref(false)

// ---------- FUN-05：按钮权限（前端体验层，后端仍强制校验） ----------
const WRITE_ROLES = ['ADMIN', 'SEC_ADMIN']
const isAdminRole = computed(() => WRITE_ROLES.includes(permStore.role))
const dataScope = computed(() => String(permStore.dataScope || '').toUpperCase())

function ownerOf(row) {
  return row?.createdBy ?? row?.owner ?? row?.createBy ?? row?.createdByUsername ?? ''
}
function isOwner(row) {
  return !!permStore.username && ownerOf(row) === permStore.username
}

/** 新建类操作（无归属对象）拒绝原因；空串表示允许 */
const createDenyReason = computed(() => {
  if (!isAdminRole.value) return '仅 ADMIN / SEC_ADMIN 可执行新建操作'
  if (dataScope.value === 'NODE') return '当前数据范围为「本节点」，无归属对象默认拒绝写操作'
  return ''
})

/** 行级写操作（改名/删除/启停）拒绝原因；空串表示允许 */
function writeDenyReason(row) {
  if (!isAdminRole.value) return '仅 ADMIN / SEC_ADMIN 可执行写操作'
  const scope = dataScope.value
  if (scope === 'ALL' || scope === '') return ''
  if (scope === 'NODE') return '当前数据范围为「本节点」，无归属对象默认拒绝写操作'
  if (scope === 'SELF') {
    return isOwner(row) ? '' : '当前数据范围为「仅本人」，仅可操作本人创建的记录'
  }
  return '未知数据范围，已拒绝写操作'
}

function errMsg(e, fallback = '操作失败') {
  if (!e) return fallback
  if (typeof e === 'string') return e
  return e.message || e?.response?.data?.message || e?.data?.message || fallback
}

// ---------- 列表加载 ----------
async function loadSaved() {
  loading.value = true
  try {
    const res = await savedSearchApi.list(savedPage.value, 20)
    savedList.value = res?.data?.list || []
    savedTotal.value = Number(res?.data?.total || 0)
  } catch (e) {
    ElMessage.error(errMsg(e, '加载保存的检索失败'))
  } finally { loading.value = false }
}
async function loadScheduled() {
  loading.value = true
  try {
    const res = await scheduledSearchApi.list(schedPage.value, 20)
    scheduledList.value = res?.data?.list || []
    schedTotal.value = Number(res?.data?.total || 0)
  } catch (e) {
    ElMessage.error(errMsg(e, '加载定时检索失败'))
  } finally { loading.value = false }
}
function load() { activeTab.value === 'saved' ? loadSaved() : loadScheduled() }
onMounted(load)

/** FUN-04：加载全部可选保存检索（不再局限于当前页；total 已知时并发拉取剩余页） */
async function loadAllSavedOptions() {
  savedOptionsLoading.value = true
  try {
    const size = 200
    const first = await savedSearchApi.list(1, size)
    const firstList = Array.isArray(first?.data?.list) ? first.data.list : []
    const total = Number(first?.data?.total || 0)
    let all = [...firstList]
    if (firstList.length === size) {
      if (total > size) {
        const pages = Math.min(50, Math.ceil(total / size))
        const rest = await Promise.all(
          Array.from({ length: pages - 1 }, (_, i) => savedSearchApi.list(i + 2, size))
        )
        for (const r of rest) {
          if (Array.isArray(r?.data?.list)) all.push(...r.data.list)
        }
      } else {
        // total 缺失时退化为顺序翻页，并设置上限保护
        let page = 2
        while (all.length < 10000) {
          const r = await savedSearchApi.list(page++, size)
          const list = Array.isArray(r?.data?.list) ? r.data.list : []
          all.push(...list)
          if (list.length < size) break
        }
      }
    }
    const seen = new Set()
    allSavedOptions.value = all.filter(s => {
      if (!s || seen.has(s.id)) return false
      seen.add(s.id)
      return true
    })
  } catch (e) {
    allSavedOptions.value = []
    ElMessage.error(errMsg(e, '加载保存的检索列表失败'))
  } finally { savedOptionsLoading.value = false }
}

// ---------- 保存的检索 ----------
function openSavedDialog() {
  const deny = createDenyReason.value
  if (deny) { ElMessage.warning(deny); return }
  Object.assign(savedForm, { name: '', pipe: 'search threatLevel>=4 | stats count by sourceIp | head 10', queryJson: '{}' })
  savedDialog.value = true
}
async function submitSaved() {
  if (!savedForm.name?.trim()) { ElMessage.warning('请输入检索名称'); return }
  loading.value = true
  try {
    await savedSearchApi.create({ name: savedForm.name, pipe: savedForm.pipe, queryJson: savedForm.queryJson })
    savedDialog.value = false
    ElMessage.success('已保存')
    await loadSaved()
  } catch (e) { ElMessage.error(errMsg(e, '保存失败')) }
  finally { loading.value = false }
}

// ---------- UX-05：执行结果展示 ----------
const runRows = computed(() => (Array.isArray(runResult.value?.rows) ? runResult.value.rows : []))
const runColumns = computed(() => {
  const cols = runResult.value?.columns
  if (Array.isArray(cols) && cols.length) {
    return cols.map(c => (typeof c === 'string' ? c : (c?.key || c?.prop || c?.label))).filter(Boolean)
  }
  const keys = new Set()
  runRows.value.forEach(r => {
    if (r && typeof r === 'object') Object.keys(r).forEach(k => keys.add(k))
  })
  return Array.from(keys)
})
const runHitCount = computed(() => {
  const v = runResult.value?.hitCount
  return v !== undefined && v !== null ? Number(v) : runRows.value.length
})

async function runSaved(row) {
  runResult.value = null
  runError.value = ''
  runTargetName.value = row?.name || ''
  runDialog.value = true
  runLoading.value = true
  try {
    const res = await savedSearchApi.run(row.id)
    const data = res?.data ?? null
    runResult.value = data
    if (data && typeof data === 'object' && data.error) runError.value = String(data.error)
  } catch (e) {
    runError.value = errMsg(e, '执行失败')
  } finally { runLoading.value = false }
}

async function copyRunResult() {
  const text = JSON.stringify(runResult.value ?? {}, null, 2)
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      ElMessage.success('执行结果已复制')
      return
    }
    throw new Error('clipboard unavailable')
  } catch (e) {
    try {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      const ok = document.execCommand('copy')
      ta.remove()
      if (ok) ElMessage.success('执行结果已复制')
      else ElMessage.warning('复制失败，请手动选择文本复制')
    } catch (_) {
      ElMessage.warning('复制失败，请手动选择文本复制')
    }
  }
}

function exportRunCsv() {
  if (!runRows.value.length) { ElMessage.warning('当前没有可导出的数据'); return }
  const safeName = String(runTargetName.value || 'result').replace(/[\\/:*?"<>|]/g, '_')
  downloadCsv(runRows.value, `saved-search-${safeName}-${Date.now()}.csv`, {
    columns: runColumns.value.map(k => ({ key: k, label: k })),
    bom: true
  })
  ElMessage.success(`已导出 ${runRows.value.length} 行`)
}

async function renameSaved(row) {
  const deny = writeDenyReason(row)
  if (deny) { ElMessage.warning(deny); return }
  try {
    const { value } = await ElMessageBox.prompt('新名称', '改名', { inputValue: row.name })
    await savedSearchApi.rename(row.id, value)
    ElMessage.success('已改名')
    await loadSaved()
  } catch (e) {
    if (e !== 'cancel' && e?.message) ElMessage.error(errMsg(e, '改名失败'))
  }
}
async function deleteSaved(row) {
  const deny = writeDenyReason(row)
  if (deny) { ElMessage.warning(deny); return }
  try {
    await ElMessageBox.confirm(`确认删除「${row.name}」？`, '删除', { type: 'warning' })
    await savedSearchApi.remove(row.id)
    ElMessage.success('已删除')
    await loadSaved()
  } catch (e) {
    if (e !== 'cancel') ElMessage.error(errMsg(e, '删除失败'))
  }
}

// ---------- 定时检索 ----------
async function openScheduledDialog() {
  const deny = createDenyReason.value
  if (deny) { ElMessage.warning(deny); return }
  // FUN-04：移除默认选中第一项，弹窗打开时拉取全部可选保存检索
  Object.assign(schedForm, { savedId: '', name: '', cron: '0 */5 * * * ?', notifyMode: 'NONE' })
  schedDialog.value = true
  await loadAllSavedOptions()
}
async function submitScheduled() {
  if (!schedForm.savedId) { ElMessage.warning('请先选择保存的检索'); return }
  if (!schedForm.cron?.trim()) { ElMessage.warning('请输入 cron 表达式'); return }
  loading.value = true
  try {
    await scheduledSearchApi.create({
      savedId: schedForm.savedId, name: schedForm.name, cron: schedForm.cron,
      notifyMode: schedForm.notifyMode, enabled: 1
    })
    schedDialog.value = false
    ElMessage.success('已创建')
    await loadScheduled()
  } catch (e) { ElMessage.error(errMsg(e, '创建失败')) }
  finally { loading.value = false }
}
async function toggleScheduled(row) {
  const deny = writeDenyReason(row)
  if (deny) { ElMessage.warning(deny); return }
  try {
    await scheduledSearchApi.toggle(row.id, row.enabled === 1 ? 0 : 1)
    ElMessage.success('已更新')
    await loadScheduled()
  } catch (e) { ElMessage.error(errMsg(e, '更新失败')) }
}
async function deleteScheduled(row) {
  const deny = writeDenyReason(row)
  if (deny) { ElMessage.warning(deny); return }
  try {
    await ElMessageBox.confirm(`确认删除「${row.name}」？`, '删除', { type: 'warning' })
    await scheduledSearchApi.remove(row.id)
    ElMessage.success('已删除')
    await loadScheduled()
  } catch (e) {
    if (e !== 'cancel') ElMessage.error(errMsg(e, '删除失败'))
  }
}
async function openRuns(row) {
  try {
    const res = await scheduledSearchApi.runs(row.id, 1, 50)
    runs.value = res?.data?.list || []
    runsDialog.value = true
  } catch (e) { ElMessage.error(errMsg(e, '加载执行历史失败')) }
}
</script>

<style scoped>
.page-header { display:flex; justify-content:space-between; align-items:center; margin-bottom:12px; }
.toolbar { display:flex; gap:8px; margin-bottom:10px; }
.run-body { min-height: 80px; }
.run-meta { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:10px; }
</style>
