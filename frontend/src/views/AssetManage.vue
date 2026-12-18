<template>
  <div class="page-container">
    <el-row :gutter="16" class="stat-row">
      <el-col :xs="12" :sm="6" v-for="s in statCards" :key="s.label">
        <div class="stat-card">
          <div class="stat-icon" :style="{ background: s.color }"><el-icon :size="26"><component :is="s.icon" /></el-icon></div>
          <div class="stat-info"><div class="stat-value">{{ s.value }}</div><div class="stat-label">{{ s.label }}</div></div>
        </div>
      </el-col>
    </el-row>

    <div class="search-bar">
      <el-form :inline="true" :model="query">
        <el-form-item label="关键词">
          <el-input v-model="query.keyword" placeholder="资产名称/IP" clearable prefix-icon="Search" style="width:180px" />
        </el-form-item>
        <el-form-item label="资产类型">
          <el-select v-model="query.assetType" placeholder="全部" clearable style="width:140px">
            <el-option v-for="t in assetTypes" :key="t" :label="t" :value="t" />
          </el-select>
        </el-form-item>
        <el-form-item label="等保定级">
          <el-select v-model="query.classifiedLevel" placeholder="全部" clearable style="width:120px">
            <el-option v-for="l in 5" :key="l" :label="`${l}级`" :value="l" />
          </el-select>
        </el-form-item>
        <el-form-item label="生命周期">
          <el-select v-model="query.lifecycleStatus" placeholder="全部" clearable style="width:130px">
            <el-option v-for="s in lifecycleOptions" :key="s.value" :label="s.label" :value="s.value" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" icon="Search" @click="doSearch">查询</el-button>
          <el-button type="success" icon="Plus" @click="openAdd">新增资产</el-button>
          <el-button icon="MagicStick" @click="runDiscover" :loading="discovering">自动发现</el-button>
          <el-button icon="Connection" @click="runProbe" :loading="probing">健康探测</el-button>
        </el-form-item>
      </el-form>
    </div>

    <div class="table-card">
      <el-table :data="tableData" border stripe size="small" style="width:100%" v-loading="loading">
        <el-table-column prop="assetName" label="资产名称" min-width="170" />
        <el-table-column prop="assetIp" label="资产IP" width="130" />
        <el-table-column prop="assetType" label="资产类型" width="100">
          <template #default="{ row }"><el-tag size="small" effect="plain">{{ row.assetType }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="classifiedLevel" label="等保定级" width="90" align="center">
          <template #default="{ row }">
            <el-tag :type="levelType(row.classifiedLevel)" size="small" effect="dark">{{ row.classifiedLevel || '-' }}级</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="lifecycleStatus" label="生命周期" width="110" align="center">
          <template #default="{ row }">
            <el-tag :type="lifeType(row.lifecycleStatus)" size="small">{{ lifeText(row.lifecycleStatus) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="riskScore" label="风险分" width="90" align="center">
          <template #default="{ row }">
            <span :style="{ color: (row.riskScore||0) >= 70 ? '#f56c6c' : (row.riskScore||0) >= 40 ? '#e6a23c' : '#67c23a', fontWeight: 600 }">
              {{ row.riskScore ?? 0 }}
            </span>
          </template>
        </el-table-column>
        <el-table-column prop="owner" label="责任人" width="90" />
        <el-table-column prop="status" label="运行状态" width="90" align="center">
          <template #default="{ row }">
            <el-tag :type="row.status ? 'success' : 'info'" size="small">{{ row.status ? '在线' : '离线' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="discoverSource" label="纳管来源" width="90">
          <template #default="{ row }">{{ sourceText(row.discoverSource) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="180" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="openDetail(row)">详情</el-button>
            <el-button link type="primary" size="small" @click="editAsset(row)">编辑</el-button>
            <el-dropdown @command="cmd => handleCommand(cmd, row)" trigger="click">
              <el-button link type="warning" size="small">生命周期<el-icon class="el-icon--right"><ArrowDown /></el-icon></el-button>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item command="ACTIVE">在册</el-dropdown-item>
                  <el-dropdown-item command="IDLE">闲置</el-dropdown-item>
                  <el-dropdown-item command="RETIRED">退役</el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
            <el-button link type="danger" size="small" @click="deleteAsset(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div class="pagination">
        <el-pagination v-model:current-page="page" v-model:page-size="size" :total="total"
          :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
          @current-change="loadAssets" @size-change="loadAssets" />
      </div>
    </div>

    <el-dialog v-model="dialogVisible" :title="isEdit ? '编辑资产' : '新增资产'" width="620px">
      <el-form :model="form" label-width="92px" :rules="formRules" ref="formRef">
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12"><el-form-item label="资产名称" prop="assetName"><el-input v-model="form.assetName" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="资产IP" prop="assetIp"><el-input v-model="form.assetIp" /></el-form-item></el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12">
            <el-form-item label="资产类型" prop="assetType">
              <el-select v-model="form.assetType" style="width:100%"><el-option v-for="t in assetTypes" :key="t" :label="t" :value="t" /></el-select>
            </el-form-item>
          </el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="厂商"><el-input v-model="form.vendor" /></el-form-item></el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12"><el-form-item label="操作系统"><el-input v-model="form.os" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="责任人"><el-input v-model="form.owner" /></el-form-item></el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12">
            <el-form-item label="等保定级">
              <el-select v-model="form.classifiedLevel" style="width:100%">
                <el-option v-for="l in 5" :key="l" :label="`${l}级`" :value="l" />
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="重要程度">
          <el-rate v-model="form.importance" :colors="['#99A9BF','#F7BA2A','#FF9900']" />
        </el-form-item>
        <el-form-item label="标签备注"><el-input v-model="form.tags" type="textarea" :rows="2" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible=false">取消</el-button>
        <el-button type="primary" @click="saveAsset">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="detailVisible" title="资产画像与生命周期" width="720px">
      <template v-if="detail.asset">
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="资产名称">{{ detail.asset.assetName }}</el-descriptions-item>
          <el-descriptions-item label="资产IP">{{ detail.asset.assetIp }}</el-descriptions-item>
          <el-descriptions-item label="等保定级">{{ detail.asset.classifiedLevel || '-' }} 级</el-descriptions-item>
          <el-descriptions-item label="生命周期">{{ lifeText(detail.asset.lifecycleStatus) }}</el-descriptions-item>
          <el-descriptions-item label="风险分">{{ detail.asset.riskScore ?? 0 }}</el-descriptions-item>
          <el-descriptions-item label="关联告警">{{ detail.asset.alertCount ?? 0 }}</el-descriptions-item>
          <el-descriptions-item label="健康状态">{{ detail.asset.healthStatus || '-' }}</el-descriptions-item>
          <el-descriptions-item label="最后存活">{{ fmtTime(detail.asset.lastSeenTime) }}</el-descriptions-item>
        </el-descriptions>
        <div class="detail-title">生命周期留痕</div>
        <el-table :data="detail.history || []" size="small" border max-height="240" style="width:100%">
          <el-table-column prop="createTime" label="时间" width="160" />
          <el-table-column prop="action" label="动作" width="110" />
          <el-table-column prop="fromStatus" label="变更前" width="110" />
          <el-table-column prop="toStatus" label="变更后" width="110" />
          <el-table-column prop="operator" label="操作人" width="100" />
          <el-table-column prop="detail" label="说明" min-width="180" />
        </el-table>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { assetApi } from '@/api'

const assetTypes = ['网络设备','安全设备','服务器','数据库','应用','终端']
const lifecycleOptions = [
  { value:'DISCOVERED', label:'已发现' }, { value:'ACTIVE', label:'在册' },
  { value:'IDLE', label:'闲置' }, { value:'RETIRED', label:'已退役' }
]
const query = reactive({ keyword:'', assetType:'', classifiedLevel:null, lifecycleStatus:'' })
const page = ref(1), size = ref(20), total = ref(0)
const tableData = ref([]), loading = ref(false)
const stats = reactive({ total:0, online:0, offline:0, core:0, classified:0, risk:0 })
const dialogVisible = ref(false), isEdit = ref(false), formRef = ref()
const detailVisible = ref(false), detail = ref({})
const discovering = ref(false), probing = ref(false)
const emptyForm = { id:null, assetName:'', assetIp:'', assetType:'', vendor:'', os:'', owner:'', importance:3, classifiedLevel:3, tags:'' }
const form = reactive({ ...emptyForm })
const formRules = {
  assetName: [{ required:true, message:'请输入资产名称', trigger:'blur' }],
  assetIp: [{ required:true, message:'请输入资产IP', trigger:'blur' }],
  assetType: [{ required:true, message:'请选择类型', trigger:'change' }]
}
const statCards = computed(() => [
  { label:'资产总数', value:stats.total, icon:'Monitor', color:'linear-gradient(135deg,#1a56db,#409eff)' },
  { label:'在线资产', value:stats.online, icon:'CircleCheck', color:'linear-gradient(135deg,#009688,#4caf50)' },
  { label:'等保三级以上', value:stats.classified, icon:'Star', color:'linear-gradient(135deg,#ff7d00,#ffb74d)' },
  { label:'风险资产', value:stats.risk, icon:'Warning', color:'linear-gradient(135deg,#d93026,#ef5350)' }
])

const levelType = l => l >= 5 ? 'danger' : l === 4 ? 'warning' : l === 3 ? 'primary' : 'info'
const lifeType = s => ({ ACTIVE:'success', DISCOVERED:'primary', IDLE:'warning', RETIRED:'info' }[s] || 'info')
const lifeText = s => ({ ACTIVE:'在册', DISCOVERED:'已发现', IDLE:'闲置', RETIRED:'已退役' }[s] || s || '-')
const sourceText = s => ({ MANUAL:'手工', AUTO:'自动发现', AGENT:'Agent' }[s] || s || '-')
const fmtTime = t => t ? String(t).replace('T',' ').slice(0,19) : '-'

async function loadAssets() {
  loading.value = true
  try {
    const params = { page: page.value, size: size.value }
    if (query.keyword) params.keyword = query.keyword
    if (query.assetType) params.assetType = query.assetType
    if (query.classifiedLevel) params.classifiedLevel = query.classifiedLevel
    if (query.lifecycleStatus) params.lifecycleStatus = query.lifecycleStatus
    const res = await assetApi.page(params)
    const data = res?.data || {}
    tableData.value = data.list || []
    total.value = Number(data.total || 0)
  } catch (e) { tableData.value = []; total.value = 0 }
  finally { loading.value = false }
}
async function loadStats() {
  try {
    const [s, profile] = await Promise.all([assetApi.statistics(), assetApi.profile()])
    Object.assign(stats, s?.data || {})
    stats.classified = (s?.data?.classified || 0)
    stats.risk = (profile?.data?.topRisk || []).filter(a => Number(a.score || 0) >= 40).length
  } catch (e) { /* ignore */ }
}
function doSearch() {
  if (page.value !== 1) page.value = 1
  else loadAssets()
}
function openAdd() {
  isEdit.value = false
  Object.assign(form, emptyForm)
  dialogVisible.value = true
}
function editAsset(row) {
  isEdit.value = true
  Object.assign(form, {
    id: row.id, assetName: row.assetName, assetIp: row.assetIp, assetType: row.assetType,
    vendor: row.vendor || '', os: row.os || '', owner: row.owner || '',
    importance: row.importance ?? 3, classifiedLevel: row.classifiedLevel ?? 3, tags: row.tags || ''
  })
  dialogVisible.value = true
}
function saveAsset() {
  formRef.value.validate(async valid => {
    if (!valid) return
    try {
      await assetApi.save({ ...form })
      dialogVisible.value = false
      ElMessage.success('保存成功')
      await Promise.all([loadAssets(), loadStats()])
    } catch (e) { /* ignore */ }
  })
}
function deleteAsset(row) {
  ElMessageBox.confirm(`确认删除资产「${row.assetName}」？`,'提示',{type:'warning'}).then(async () => {
    try {
      await assetApi.remove(row.id)
      ElMessage.success('删除成功')
      await Promise.all([loadAssets(), loadStats()])
    } catch (e) { /* ignore */ }
  }).catch(()=>{})
}
async function openDetail(row) {
  try {
    const res = await assetApi.detail(row.id)
    detail.value = res?.data || {}
    detailVisible.value = true
  } catch (e) { /* ignore */ }
}
function handleCommand(cmd, row) {
  assetApi.changeLifecycle(row.id, cmd).then(() => {
    ElMessage.success('生命周期已更新')
    loadAssets(); loadStats()
  }).catch(()=>{})
}
async function runDiscover() {
  discovering.value = true
  try {
    const res = await assetApi.discover(168, 100)
    const d = res?.data || {}
    ElMessage.success(`发现候选 ${d.candidates||0} 个，新纳管 ${d.created||0} 个`)
    await Promise.all([loadAssets(), loadStats()])
  } catch (e) { /* ignore */ }
  finally { discovering.value = false }
}
async function runProbe() {
  probing.value = true
  try {
    const res = await assetApi.probe(50)
    const d = res?.data || {}
    ElMessage.success(`探测 ${d.probed||0} 个资产，在线 ${d.online||0} 个`)
    await Promise.all([loadAssets(), loadStats()])
  } catch (e) { /* ignore */ }
  finally { probing.value = false }
}
onMounted(() => { loadAssets(); loadStats() })
</script>

<style scoped>
.stat-row { margin-bottom: 16px; }
.pagination { display: flex; justify-content: flex-end; margin-top: 16px; }
.detail-title { margin: 18px 0 8px; font-weight: 600; font-size: 14px; }
</style>
