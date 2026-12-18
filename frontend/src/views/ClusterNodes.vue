<template>
  <div class="page-container">
    <el-row :gutter="16" class="stat-row">
      <el-col :xs="12" :sm="6">
        <div class="stat-card"><div class="stat-icon" style="background:linear-gradient(135deg,#1a56db,#409eff)"><el-icon :size="26"><Platform /></el-icon></div>
          <div class="stat-info"><div class="stat-value">{{ summary.total || 0 }}</div><div class="stat-label">节点总数</div></div></div>
      </el-col>
      <el-col :xs="12" :sm="6">
        <div class="stat-card"><div class="stat-icon" style="background:linear-gradient(135deg,#009688,#4caf50)"><el-icon :size="26"><CircleCheck /></el-icon></div>
          <div class="stat-info"><div class="stat-value">{{ summary.online || 0 }}</div><div class="stat-label">在线节点</div></div></div>
      </el-col>
      <el-col :xs="12" :sm="6">
        <div class="stat-card"><div class="stat-icon" style="background:linear-gradient(135deg,#909399,#c0c4cc)"><el-icon :size="26"><Warning /></el-icon></div>
          <div class="stat-info"><div class="stat-value">{{ summary.offline || 0 }}</div><div class="stat-label">离线节点</div></div></div>
      </el-col>
      <el-col :xs="12" :sm="6">
        <div class="stat-card"><div class="stat-icon" style="background:linear-gradient(135deg,#ff7d00,#ffb74d)"><el-icon :size="26"><Files /></el-icon></div>
          <div class="stat-info"><div class="stat-value">{{ formatNum(summary.totalLogs) }}</div><div class="stat-label">累计日志量</div></div></div>
      </el-col>
    </el-row>

    <div class="table-card">
      <div class="toolbar">
        <el-button type="primary" icon="Plus" size="small" @click="openNode()">注册节点</el-button>
        <el-button icon="Refresh" size="small" @click="loadAll">刷新</el-button>
        <el-tag type="info" size="small">分布式采集 · 集中式管理 · 心跳超时 90 秒自动判定离线</el-tag>
      </div>
      <el-table :data="nodes" border stripe size="small" style="width:100%" v-loading="loading">
        <el-table-column prop="nodeCode" label="节点编码" width="150" />
        <el-table-column prop="nodeName" label="节点名称" min-width="150" />
        <el-table-column prop="nodeType" label="类型" width="120">
          <template #default="{ row }"><el-tag size="small" effect="plain">{{ typeText(row.nodeType) }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="hostIp" label="节点IP" width="130" />
        <el-table-column prop="zone" label="可用区" width="110" />
        <el-table-column label="状态" width="90" align="center">
          <template #default="{ row }"><el-tag :type="row.status ? 'success' : 'info'" size="small">{{ row.status ? '在线' : '离线' }}</el-tag></template>
        </el-table-column>
        <el-table-column label="CPU / 内存" width="120" align="center">
          <template #default="{ row }">{{ row.cpuUsage ?? '-' }}% / {{ row.memoryUsage ?? '-' }}%</template>
        </el-table-column>
        <el-table-column prop="logCount" label="日志量" width="110">
          <template #default="{ row }">{{ formatNum(row.logCount) }}</template>
        </el-table-column>
        <el-table-column label="最后心跳" width="160">
          <template #default="{ row }">{{ fmt(row.heartbeatTime) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="160" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="openHeartbeat(row)">上报心跳</el-button>
            <el-button link type="primary" size="small" @click="openHistory(row)">历史</el-button>
            <el-button link type="danger" size="small" @click="removeNode(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <el-dialog v-model="nodeDialog" :title="nodeForm.id ? '编辑节点' : '注册节点'" width="520px">
      <el-form :model="nodeForm" label-width="90px">
        <el-form-item label="节点编码"><el-input v-model="nodeForm.nodeCode" :disabled="!!nodeForm.id" placeholder="例如 collector-01" /></el-form-item>
        <el-form-item label="节点名称"><el-input v-model="nodeForm.nodeName" /></el-form-item>
        <el-form-item label="节点类型">
          <el-select v-model="nodeForm.nodeType" style="width:100%">
            <el-option v-for="t in nodeTypes" :key="t.value" :label="t.label" :value="t.value" />
          </el-select>
        </el-form-item>
        <el-row :gutter="12">
          <el-col :xs="24" :sm="12"><el-form-item label="节点IP"><el-input v-model="nodeForm.hostIp" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="可用区"><el-input v-model="nodeForm.zone" /></el-form-item></el-col>
        </el-row>
        <el-form-item label="服务地址"><el-input v-model="nodeForm.endpoint" placeholder="http://ip:port" /></el-form-item>
        <el-form-item label="版本"><el-input v-model="nodeForm.version" /></el-form-item>
        <el-form-item label="备注"><el-input v-model="nodeForm.remark" type="textarea" :rows="2" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="nodeDialog=false">取消</el-button><el-button type="primary" @click="saveNode">保存</el-button></template>
    </el-dialog>

    <el-dialog v-model="hbDialog" title="模拟节点心跳上报" width="480px">
      <el-form :model="hbForm" label-width="100px">
        <el-form-item label="节点"><el-input v-model="hbForm.nodeCode" readonly /></el-form-item>
        <el-form-item label="CPU占用%"><el-input-number v-model="hbForm.cpuUsage" :min="0" :max="100" /></el-form-item>
        <el-form-item label="内存占用%"><el-input-number v-model="hbForm.memoryUsage" :min="0" :max="100" /></el-form-item>
        <el-form-item label="累计日志量"><el-input-number v-model="hbForm.logCount" :min="0" /></el-form-item>
        <el-form-item label="摘要"><el-input v-model="hbForm.detail" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="hbDialog=false">取消</el-button><el-button type="primary" @click="sendHeartbeat">上报</el-button></template>
    </el-dialog>

    <el-dialog v-model="historyDialog" title="节点心跳历史" width="760px">
      <el-table :data="history" border stripe size="small" max-height="420" style="width:100%">
        <el-table-column prop="createTime" label="时间" width="170" />
        <el-table-column prop="nodeCode" label="节点" width="140" />
        <el-table-column prop="cpuUsage" label="CPU%" width="100" />
        <el-table-column prop="memoryUsage" label="内存%" width="100" />
        <el-table-column prop="logCount" label="日志量" width="120" />
        <el-table-column prop="detail" label="摘要" min-width="160" />
      </el-table>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { clusterApi } from '@/api'

const nodeTypes = [
  { value:'CENTRAL', label:'中心管理节点' }, { value:'COLLECTOR', label:'采集节点' },
  { value:'STORAGE', label:'存储节点' }, { value:'ANALYSIS', label:'分析节点' }
]
const typeText = t => ({ CENTRAL:'中心管理', COLLECTOR:'采集', STORAGE:'存储', ANALYSIS:'分析' }[t] || t || '-')
const fmt = t => t ? String(t).replace('T',' ').slice(0,19) : '-'
const formatNum = n => typeof n === 'number' ? n.toLocaleString() : (n ?? 0)

const loading = ref(false)
const nodes = ref([]), summary = ref({}), history = ref([])
const nodeDialog = ref(false), hbDialog = ref(false), historyDialog = ref(false)
const nodeForm = reactive({}), hbForm = reactive({})

async function loadAll() {
  loading.value = true
  try {
    const [n, s] = await Promise.all([clusterApi.nodes(), clusterApi.summary()])
    nodes.value = n?.data || []
    summary.value = s?.data || {}
  } catch (e) { /* ignore */ }
  finally { loading.value = false }
}
function openNode(row) {
  Object.keys(nodeForm).forEach(k => delete nodeForm[k])
  Object.assign(nodeForm, row ? { ...row } : {
    id:null, nodeCode:'', nodeName:'', nodeType:'COLLECTOR', hostIp:'', zone:'', endpoint:'', version:'', remark:''
  })
  nodeDialog.value = true
}
async function saveNode() {
  try {
    const res = await clusterApi.save({ ...nodeForm })
    if (res?.code && res.code !== 200) { ElMessage.error(res.message || '保存失败'); return }
    nodeDialog.value = false; ElMessage.success('节点已保存'); loadAll()
  } catch (e) { /* ignore */ }
}
function removeNode(row) {
  ElMessageBox.confirm(`删除节点「${row.nodeName}」？`,'提示',{type:'warning'}).then(async () => {
    await clusterApi.remove(row.id); ElMessage.success('已删除'); loadAll()
  }).catch(()=>{})
}
function openHeartbeat(row) {
  Object.assign(hbForm, { nodeCode:row.nodeCode, cpuUsage:row.cpuUsage ?? 10, memoryUsage:row.memoryUsage ?? 30, logCount:row.logCount ?? 0, detail:'管理端模拟上报' })
  hbDialog.value = true
}
async function sendHeartbeat() {
  try {
    await clusterApi.heartbeat({ ...hbForm })
    hbDialog.value = false; ElMessage.success('心跳已上报'); loadAll()
  } catch (e) { /* ignore */ }
}
async function openHistory(row) {
  try {
    const res = await clusterApi.heartbeats(row.nodeCode, 50)
    history.value = res?.data || []
    historyDialog.value = true
  } catch (e) { /* ignore */ }
}
onMounted(loadAll)
</script>

<style scoped>
.stat-row { margin-bottom: 16px; }
.toolbar { display:flex; align-items:center; gap:12px; margin-bottom:12px; flex-wrap:wrap; }
</style>
