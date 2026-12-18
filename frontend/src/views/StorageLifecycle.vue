<template>
  <div class="page-container">
    <!-- 总览指标 -->
    <el-row :gutter="16" class="stat-row">
      <el-col :xs="12" :sm="6">
        <div class="stat-card">
          <div class="stat-icon" style="background:linear-gradient(135deg,#1a56db,#409eff)"><el-icon :size="24"><Timer /></el-icon></div>
          <div class="stat-info">
            <div class="stat-value">{{ retention.effectiveRetentionDays || 0 }}<span class="unit">天</span></div>
            <div class="stat-label">生效留存周期</div>
          </div>
        </div>
      </el-col>
      <el-col :xs="12" :sm="6">
        <div class="stat-card">
          <div class="stat-icon" style="background:linear-gradient(135deg,#009688,#4caf50)"><el-icon :size="24"><FolderOpened /></el-icon></div>
          <div class="stat-info">
            <div class="stat-value">{{ archiveStats.archives || 0 }}</div>
            <div class="stat-label">归档批次 / {{ archiveStats.records || 0 }} 条</div>
          </div>
        </div>
      </el-col>
      <el-col :xs="12" :sm="6">
        <div class="stat-card">
          <div class="stat-icon" style="background:linear-gradient(135deg,#ff7d00,#ffb74d)"><el-icon :size="24"><Files /></el-icon></div>
          <div class="stat-info">
            <div class="stat-value">{{ formatBytes(archiveStats.compressedBytes) }}</div>
            <div class="stat-label">压缩后体积（压缩率 {{ archiveStats.compressionRatio || 0 }}%）</div>
          </div>
        </div>
      </el-col>
      <el-col :xs="12" :sm="6">
        <div class="stat-card">
          <div class="stat-icon" :style="capIconStyle"><el-icon :size="24"><Coin /></el-icon></div>
          <div class="stat-info">
            <div class="stat-value">{{ maxUsedPercent }}<span class="unit">%</span></div>
            <div class="stat-label">最高卷使用率</div>
          </div>
        </div>
      </el-col>
    </el-row>

    <el-alert :type="retention.compliant ? 'success' : 'warning'" :closable="false" show-icon class="tip-alert"
      :title="retention.note || '留存策略：满足《网络安全法》日志留存不少于 6 个月要求'">
      <template #default>
        <span class="alert-line">
          法定下限 {{ retention.legalMinRetentionDays || 180 }} 天 ·
          配置 {{ retention.configuredRetentionDays || 0 }} 天 ·
          生效 {{ retention.effectiveRetentionDays || 0 }} 天 ·
          过期阈值 {{ retention.cutoffDate || '-' }} ·
          归档区间 {{ retention.oldestArchiveDate || '-' }} ~ {{ retention.newestArchiveDate || '-' }}
        </span>
      </template>
    </el-alert>

    <el-tabs v-model="activeTab" @tab-change="onTabChange">
      <!-- ==================== 归档清单 ==================== -->
      <el-tab-pane label="归档清单" name="archives">
        <div class="search-bar">
          <el-form :inline="true">
            <el-form-item label="状态">
              <el-select v-model="archiveQuery.status" placeholder="全部" clearable style="width:140px" @change="searchArchives">
                <el-option v-for="s in statusOptions" :key="s" :label="s" :value="s" />
              </el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" icon="Search" @click="searchArchives">查询</el-button>
              <el-button type="success" icon="FolderAdd" :loading="busy" @click="doArchive">归档昨天</el-button>
              <el-button type="warning" icon="CircleCheck" :loading="busy" @click="doVerifyAll">全量校验</el-button>
              <el-button type="primary" icon="Upload" :loading="busy" @click="doBackupAll">增量备份</el-button>
              <el-button type="danger" icon="Delete" :loading="busy" @click="doPurge">清理过期</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="table-card">
          <el-table :data="archiveList" border stripe size="small" style="width:100%" v-loading="archiveLoading">
            <el-table-column prop="archiveId" label="归档ID" width="180" show-overflow-tooltip />
            <el-table-column prop="partitionDate" label="分区日期" width="110" sortable />
            <el-table-column prop="recordCount" label="条数" width="90" align="right" />
            <el-table-column label="原始/压缩" min-width="150">
              <template #default="{ row }">
                {{ formatBytes(row.rawBytes) }} → {{ formatBytes(row.compressedBytes) }}
              </template>
            </el-table-column>
            <el-table-column prop="compression" label="压缩" width="90" align="center" />
            <el-table-column prop="storageVolume" label="存储卷" min-width="150" show-overflow-tooltip />
            <el-table-column prop="status" label="状态" width="100" align="center">
              <template #default="{ row }">
                <el-tag :type="statusTag(row.status)" size="small" effect="plain">{{ row.status }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="backupStatus" label="备份" width="90" align="center">
              <template #default="{ row }">
                <el-tag :type="row.backupStatus === 'DONE' ? 'success' : (row.backupStatus === 'FAILED' ? 'danger' : 'info')" size="small">
                  {{ row.backupStatus }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="哈希链" width="90" align="center">
              <template #default="{ row }">
                <el-tooltip :content="'checksum: ' + (row.checksum || '-') + '\nchain: ' + (row.chainHash || '-')" placement="top">
                  <el-icon color="#67c23a"><Lock /></el-icon>
                </el-tooltip>
              </template>
            </el-table-column>
            <el-table-column label="操作" width="200" fixed="right">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="doVerify(row)">校验</el-button>
                <el-button link type="warning" size="small" :disabled="row.status === 'PURGED'" @click="doBackup(row)">备份</el-button>
                <el-button link type="success" size="small" :disabled="row.status === 'PURGED'" @click="openRestore(row)">取证</el-button>
              </template>
            </el-table-column>
          </el-table>
          <div class="pagination">
            <el-pagination v-model:current-page="archivePage" v-model:page-size="archiveSize" :total="archiveTotal"
              :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
              @current-change="loadArchives" @size-change="loadArchives" />
          </div>
        </div>
      </el-tab-pane>

      <!-- ==================== 容量与备份 ==================== -->
      <el-tab-pane label="容量与备份" name="capacity">
        <el-row :gutter="16">
          <el-col :xs="24" :lg="15">
            <div class="table-card section-card">
              <div class="section-title"><el-icon><Coin /></el-icon> 存储卷容量</div>
              <el-table :data="roots" border style="width:100%">
                <el-table-column prop="path" label="存储卷" min-width="200" show-overflow-tooltip />
                <el-table-column label="使用率" min-width="200">
                  <template #default="{ row }">
                    <div class="usage-cell">
                      <el-progress class="usage-bar" :percentage="usageOf(row)" :status="progressStatus(row.level)"
                        :stroke-width="10" :show-text="false" />
                      <span class="usage-text" :class="'usage-' + String(row.level || 'OK').toLowerCase()">
                        {{ usageOf(row) }}%
                      </span>
                    </div>
                  </template>
                </el-table-column>
                <el-table-column label="已用/总量" min-width="150">
                  <template #default="{ row }">{{ formatBytes(row.usedBytes) }} / {{ formatBytes(row.totalBytes) }}</template>
                </el-table-column>
                <el-table-column prop="level" label="级别" width="100" align="center">
                  <template #default="{ row }">
                    <el-tag :type="levelTag(row.level)" size="small">{{ row.level }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="writable" label="可写" width="70" align="center">
                  <template #default="{ row }">{{ row.writable ? '是' : '否' }}</template>
                </el-table-column>
              </el-table>
              <div class="volume-bar">
                <el-input v-model="newVolume" placeholder="新增存储卷绝对路径，如 D:\\log-archive" style="max-width:420px" />
                <el-button type="primary" icon="Plus" :loading="busy" @click="doAddVolume">在线扩容</el-button>
              </div>
              <el-alert :type="capacity.needExpansion ? 'error' : 'info'" :closable="false" show-icon
                :title="capacity.suggestion || '容量正常'" class="inner-alert" />
            </div>
          </el-col>
          <el-col :xs="24" :lg="9">
            <div class="table-card section-card">
              <div class="section-title"><el-icon><Upload /></el-icon> 备份状态</div>
              <el-descriptions :column="1" border>
                <el-descriptions-item label="备份开关">{{ backup.enabled ? '已启用' : '未启用' }}</el-descriptions-item>
                <el-descriptions-item label="备份类型">{{ backup.type || '-' }}</el-descriptions-item>
                <el-descriptions-item label="备份目标">{{ backup.target || '-' }}</el-descriptions-item>
                <el-descriptions-item label="待备份">{{ backup.pending ?? 0 }}</el-descriptions-item>
                <el-descriptions-item label="已备份">{{ backup.backedUp ?? 0 }}</el-descriptions-item>
                <el-descriptions-item label="最近备份">{{ backup.lastBackupTime || '-' }}</el-descriptions-item>
              </el-descriptions>
              <div class="desc-tip">支持 FTP / NFS / 本地目录三种备份策略，上传前后双向校验 SHA-256，确保归档文件完整可信。</div>
            </div>
          </el-col>
        </el-row>
      </el-tab-pane>

      <!-- ==================== 范式化引擎 ==================== -->
      <el-tab-pane label="范式化引擎" name="normalizer">
        <el-row :gutter="16">
          <el-col :xs="24" :lg="12">
            <div class="table-card section-card">
              <div class="section-title"><el-icon><Cpu /></el-icon> 解析器命中分布（累计 {{ normStats.total || 0 }} 条）</div>
              <div v-if="parserRows.length === 0" class="empty-tip">暂无解析数据</div>
              <div v-for="item in parserRows" :key="item.name" class="bar-item">
                <span class="bar-name">{{ item.name }}</span>
                <el-progress :percentage="item.percent" :stroke-width="12" style="flex:1" />
                <span class="bar-count">{{ item.count }}</span>
              </div>
              <el-divider />
              <div class="status-tags">
                <el-tag v-for="(v, k) in normStats.byStatus || {}" :key="k" :type="statusTag(k)" size="small" effect="plain">
                  {{ k }}：{{ v }}
                </el-tag>
              </div>
            </div>
          </el-col>
          <el-col :xs="24" :lg="12">
            <div class="table-card section-card">
              <div class="section-title">
                <el-icon><Grid /></el-icon> 维度字典（共 {{ dimTotal }} 个维度）
                <el-select v-model="dimCategory" placeholder="全部分类" clearable size="small" style="width:150px;margin-left:auto" @change="loadDimensions">
                  <el-option v-for="(v, k) in dimCategories" :key="k" :label="k + ' (' + v + ')'" :value="k" />
                </el-select>
              </div>
              <div class="dim-wrap">
                <el-tag v-for="d in dimensions" :key="d.name" size="small" effect="plain" class="dim-tag"
                  :title="'分类：' + d.category + '，类型：' + d.type + '，别名 ' + d.aliasCount + ' 个'">
                  {{ d.name }}
                </el-tag>
              </div>
            </div>
          </el-col>
        </el-row>

        <div class="table-card section-card">
          <div class="section-title"><el-icon><MagicStick /></el-icon> 在线试解析</div>
          <el-input v-model="testRaw" type="textarea" :rows="4" placeholder="粘贴任意格式日志，如 CEF、LEEF、JSON、syslog、key=value 或 Windows 事件日志" />
          <div class="test-bar">
            <el-button type="primary" icon="MagicStick" :loading="testLoading" @click="doTest">解析</el-button>
            <el-button icon="DocumentCopy" @click="fillSample">填充示例</el-button>
          </div>
          <div v-if="testResult" class="test-result">
            <el-descriptions :column="3" border size="small">
              <el-descriptions-item label="解析状态">
                <el-tag :type="statusTag(testResult.parseStatus)" size="small">{{ testResult.parseStatus }}</el-tag>
              </el-descriptions-item>
              <el-descriptions-item label="解析器">{{ testResult.parserName }}</el-descriptions-item>
              <el-descriptions-item label="维度数">{{ testResult.attributeCount }} / {{ testDimList.length }}</el-descriptions-item>
              <el-descriptions-item label="源 → 目的">{{ testResult.sourceIp || '-' }} → {{ testResult.destIp || '-' }}</el-descriptions-item>
              <el-descriptions-item label="账号/主机">{{ testResult.userName || '-' }} / {{ testResult.hostName || '-' }}</el-descriptions-item>
              <el-descriptions-item label="水印">
                <span class="mono">{{ testResult.watermark || '未加水印' }}</span>
              </el-descriptions-item>
            </el-descriptions>
            <div class="dim-wrap" v-if="testDimList.length">
              <el-tag v-for="d in testDimList" :key="d" size="small" type="success" effect="plain" class="dim-tag">{{ d }}</el-tag>
            </div>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>

    <!-- 取证预览 -->
    <el-dialog v-model="restoreVisible" :title="'归档取证预览 - ' + restoreArchiveId" width="860px">
      <el-table :data="restoreRows" size="small" border max-height="460">
        <el-table-column prop="logTime" label="时间" width="170" />
        <el-table-column prop="sourceIp" label="源IP" width="130" />
        <el-table-column prop="userName" label="账号" width="110" />
        <el-table-column prop="eventName" label="事件" min-width="140" show-overflow-tooltip />
        <el-table-column prop="rawMessage" label="原始日志" min-width="220" show-overflow-tooltip />
      </el-table>
      <template #footer>
        <span class="restore-tip">仅展示前 {{ restoreRows.length }} 条，完整数据请解压归档文件取证</span>
        <el-button @click="restoreVisible = false">关闭</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { storageLifecycleApi, normalizerApi } from '@/api'

const activeTab = ref('archives')
const busy = ref(false)

// ---------- 总览 ----------
const retention = ref({})
const capacity = ref({})
const backup = ref({})
const archiveStats = ref({})
const roots = computed(() => capacity.value.roots || [])
const maxUsedPercent = computed(() => {
  const list = roots.value
  if (!list.length) return 0
  return Math.max(...list.map(r => Number(r.usedPercent || 0)))
})
const capIconStyle = computed(() => {
  const p = maxUsedPercent.value
  if (p >= (capacity.value.criticalPercent || 90)) return 'background:linear-gradient(135deg,#f56c6c,#ff9a9a)'
  if (p >= (capacity.value.warnPercent || 75)) return 'background:linear-gradient(135deg,#e6a23c,#f3c96b)'
  return 'background:linear-gradient(135deg,#7c4dff,#b388ff)'
})

async function loadStatus() {
  try {
    const res = await storageLifecycleApi.status()
    const data = res?.data || {}
    retention.value = data.retention || {}
    capacity.value = data.capacity || {}
    backup.value = data.backup || {}
    archiveStats.value = data.archiveStats || {}
  } catch (e) { /* 拦截器已提示 */ }
}

// ---------- 归档清单 ----------
const statusOptions = ['SEALED', 'VERIFIED', 'CORRUPTED', 'PURGED']
const archiveQuery = reactive({ status: '' })
const archivePage = ref(1), archiveSize = ref(20), archiveTotal = ref(0)
const archiveList = ref([]), archiveLoading = ref(false)

async function loadArchives() {
  archiveLoading.value = true
  try {
    const params = { page: archivePage.value, size: archiveSize.value }
    if (archiveQuery.status) params.status = archiveQuery.status
    const res = await storageLifecycleApi.archives(params)
    const data = res?.data || {}
    archiveList.value = data.list || []
    archiveTotal.value = Number(data.total || 0)
  } catch (e) {
    archiveList.value = []
    archiveTotal.value = 0
  } finally {
    archiveLoading.value = false
  }
}
function searchArchives() {
  if (archivePage.value !== 1) archivePage.value = 1
  else loadArchives()
}

function runAction(fn, confirmText, successText) {
  const exec = async () => {
    busy.value = true
    try {
      const res = await fn()
      ElMessage.success(successText + (res?.data ? '：' + brief(res.data) : ''))
      await Promise.all([loadStatus(), loadArchives()])
    } catch (e) { /* 拦截器已提示 */ } finally {
      busy.value = false
    }
  }
  if (!confirmText) { exec(); return }
  ElMessageBox.confirm(confirmText, '确认操作', { type: 'warning' }).then(exec).catch(() => {})
}

function doArchive() {
  runAction(() => storageLifecycleApi.archive(), '将把昨天的日志压缩归档并写入哈希链，确认继续？', '归档完成')
}
function doVerifyAll() {
  runAction(() => storageLifecycleApi.verifyAll(), null, '全量校验完成')
}
function doBackupAll() {
  runAction(() => storageLifecycleApi.backupAll(), null, '增量备份完成')
}
function doPurge() {
  runAction(() => storageLifecycleApi.purge(), '将删除超过留存期的归档文件（清单保留），确认继续？', '清理完成')
}
function doVerify(row) {
  runAction(() => storageLifecycleApi.verify(row.archiveId), null, '校验完成')
}
function doBackup(row) {
  runAction(() => storageLifecycleApi.backup(row.archiveId), null, '备份完成')
}

function doAddVolume() {
  if (!newVolume.value.trim()) { ElMessage.warning('请输入存储卷路径'); return }
  runAction(() => storageLifecycleApi.addVolume(newVolume.value.trim()), null, '扩容完成')
}

const newVolume = ref('')

// ---------- 取证 ----------
const restoreVisible = ref(false)
const restoreArchiveId = ref('')
const restoreRows = ref([])
async function openRestore(row) {
  try {
    const res = await storageLifecycleApi.restore(row.archiveId, 100)
    restoreRows.value = res?.data || []
    restoreArchiveId.value = row.archiveId
    restoreVisible.value = true
  } catch (e) { /* ignore */ }
}

// ---------- 范式化 ----------
const normStats = ref({})
const parserRows = computed(() => {
  const map = normStats.value.byParser || {}
  const total = Object.values(map).reduce((a, b) => a + Number(b), 0)
  return Object.entries(map)
    .map(([name, count]) => ({ name, count: Number(count), percent: total ? Math.round(Number(count) * 1000 / total) / 10 : 0 }))
    .sort((a, b) => b.count - a.count)
})
const dimensions = ref([])
const dimTotal = ref(0)
const dimCategories = ref({})
const dimCategory = ref('')
const testRaw = ref('')
const testLoading = ref(false)
const testResult = ref(null)
const testDimList = computed(() => {
  const dims = testResult.value?.dimensions
  if (!dims) return []
  if (Array.isArray(dims)) return dims
  return Object.entries(dims).map(([k, v]) => `${k}=${v}`)
})

async function loadNormStats() {
  try {
    const res = await normalizerApi.stats()
    normStats.value = res?.data || {}
  } catch (e) { /* ignore */ }
}
async function loadDimensions() {
  try {
    const res = await normalizerApi.dimensions(dimCategory.value || undefined)
    const data = res?.data || {}
    dimensions.value = data.dimensions || []
    dimTotal.value = Number(data.total || 0)
    dimCategories.value = data.categories || {}
  } catch (e) { /* ignore */ }
}
async function doTest() {
  if (!testRaw.value.trim()) { ElMessage.warning('请输入待解析日志'); return }
  testLoading.value = true
  try {
    const res = await normalizerApi.test({ raw: testRaw.value, datasource: '在线试解析', protocol: 'HTTP' })
    testResult.value = res?.data || null
    loadNormStats()
  } catch (e) { /* ignore */ } finally {
    testLoading.value = false
  }
}
function fillSample() {
  testRaw.value = 'CEF:0|PaloAlto|PAN-OS|10.2|4001|Threat Log|8|src=10.10.1.23 dst=8.8.8.8 spt=51423 dpt=443 proto=TCP suser=admin@corp.cn msg=Blocked malicious TLS handshake'
}

// ---------- 工具 ----------
function onTabChange(name) {
  if (name === 'capacity') loadStatus()
  if (name === 'normalizer') { loadNormStats(); if (!dimensions.value.length) loadDimensions() }
}
function formatBytes(v) {
  const n = Number(v || 0)
  if (n <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let i = 0, value = n
  while (value >= 1024 && i < units.length - 1) { value /= 1024; i++ }
  return (Math.round(value * 10) / 10) + ' ' + units[i]
}
function statusTag(s) {
  return { PARSED: 'success', PARTIAL: 'warning', UNRECOGNIZED: 'info', SEALED: 'primary', VERIFIED: 'success', CORRUPTED: 'danger', PURGED: 'info' }[s] || 'info'
}
function levelTag(l) {
  return { OK: 'success', WARN: 'warning', CRITICAL: 'danger' }[l] || 'info'
}
function progressStatus(l) {
  return { OK: 'success', WARN: 'warning', CRITICAL: 'exception' }[l] || ''
}
/** 使用率归一化到 0-100，避免异常后端数据导致进度条越界 */
function usageOf(row) {
  return Math.min(100, Math.max(0, Number(row.usedPercent || 0)))
}
function brief(data) {
  const keys = ['archiveId', 'purged', 'valid', 'success', 'records', 'freedBytes']
  const parts = keys.filter(k => data[k] !== undefined && data[k] !== null)
    .map(k => k === 'freedBytes' ? `释放 ${formatBytes(data[k])}` : `${k}=${data[k]}`)
  return parts.join('，')
}

onMounted(() => {
  loadStatus()
  loadArchives()
})
</script>

<style scoped>
.stat-row { margin-bottom: 16px; }
.unit { font-size: 14px; margin-left: 2px; }
.tip-alert { margin-bottom: 16px; }
.alert-line { font-size: 13px; line-height: 1.7; }
.section-card { margin-bottom: 16px; }
.section-title {
  display: flex; align-items: center; gap: 6px;
  font-size: 14px; font-weight: 600; margin-bottom: 12px;
}
.pagination { display: flex; justify-content: flex-end; margin-top: 16px; }
.volume-bar { display: flex; gap: 10px; margin-top: 14px; flex-wrap: wrap; }
.inner-alert { margin-top: 14px; }
.desc-tip { margin-top: 12px; font-size: 12px; color: #909399; line-height: 1.6; }
/* 使用率：进度条与百分比在同一行显示，数字右对齐固定宽度，避免文字挤进细条内 */
.usage-cell { display: flex; align-items: center; gap: 10px; }
.usage-bar { flex: 1; min-width: 80px; }
.usage-text {
  width: 46px; flex: none; text-align: right;
  font-size: 14px; font-weight: 600; color: #303133;
  font-variant-numeric: tabular-nums;
}
.usage-ok { color: #67c23a; }
.usage-warn { color: #e6a23c; }
.usage-critical { color: #f56c6c; }
.bar-item { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; }
.bar-name { width: 130px; font-size: 13px; color: #606266; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.bar-count { width: 70px; text-align: right; font-size: 13px; color: #303133; }
.status-tags { display: flex; flex-wrap: wrap; gap: 8px; }
.dim-wrap { display: flex; flex-wrap: wrap; gap: 6px; max-height: 260px; overflow-y: auto; }
.dim-tag { margin: 0; }
.dim-tags { margin-top: 10px; }
.test-bar { display: flex; gap: 10px; margin: 12px 0; }
.test-result { margin-top: 12px; }
.mono { font-family: Consolas, Monaco, monospace; font-size: 12px; }
.empty-tip { color: #909399; font-size: 13px; padding: 12px 0; }
.restore-tip { float: left; font-size: 12px; color: #909399; line-height: 32px; }
@media (max-width: 767px) {
  .bar-name { width: 90px; }
  .bar-count { width: 48px; }
}
</style>
