<template>
  <div class="page-container">
    <div class="search-bar">
      <el-form :inline="true" :model="query">
        <el-form-item label="关联维度">
          <el-select v-model="query.dimension" placeholder="全部" clearable style="width:150px">
            <el-option label="源IP" value="SOURCE_IP" />
            <el-option label="账号" value="USER_NAME" />
            <el-option label="目的IP" value="DEST_IP" />
          </el-select>
        </el-form-item>
        <el-form-item label="关键词">
          <el-input v-model="query.keyword" placeholder="主体IP/账号" clearable style="width:180px" />
        </el-form-item>
        <el-form-item label="最低威胁等级">
          <el-select v-model="query.minLevel" placeholder="全部" clearable style="width:130px">
            <el-option v-for="l in [1,2,3,4,5]" :key="l" :label="'等级 ' + l" :value="l" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" icon="Search" @click="loadChains">查询</el-button>
          <el-button type="success" icon="MagicStick" :loading="analyzing" @click="analyzeNow">立即分析</el-button>
        </el-form-item>
      </el-form>
      <div class="rule-summary">
        <el-tag effect="plain">事件链 {{ stats.total }} 条</el-tag>
        <el-tag type="danger" effect="plain">高风险(≥80分) {{ stats.highRisk }} 条</el-tag>
        <el-tag type="warning" effect="plain">跨3+设备 {{ stats.multiDevice }} 条</el-tag>
        <el-tag type="info" effect="plain">近24小时 {{ stats.last24h }} 条</el-tag>
      </div>
    </div>

    <div class="table-card">
      <el-table :data="tableData" border stripe size="small" style="width:100%" v-loading="loading">
        <el-table-column prop="chainTitle" label="事件链" min-width="220" show-overflow-tooltip />
        <el-table-column prop="dimension" label="维度" width="100" align="center">
          <template #default="{ row }">
            <el-tag size="small" effect="plain">{{ dimText(row.dimension) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="dimKey" label="主体" width="140" show-overflow-tooltip />
        <el-table-column prop="deviceCount" label="跨设备数" width="90" sortable align="center">
          <template #default="{ row }">
            <el-tag :type="row.deviceCount >= 3 ? 'danger' : 'info'" size="small" effect="dark">{{ row.deviceCount }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="eventCount" label="事件数" width="80" sortable align="center" />
        <el-table-column prop="alertCount" label="告警数" width="80" align="center" />
        <el-table-column prop="maxThreatLevel" label="威胁等级" width="90" align="center">
          <template #default="{ row }">
            <el-tag :class="'tag-level-' + row.maxThreatLevel" size="small" effect="dark">{{ levelText(row.maxThreatLevel) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="riskScore" label="风险分" width="150">
          <template #default="{ row }">
            <el-progress :percentage="row.riskScore" :stroke-width="10"
              :color="row.riskScore >= 80 ? '#f56c6c' : row.riskScore >= 60 ? '#e6a23c' : '#67c23a'" />
          </template>
        </el-table-column>
        <el-table-column prop="startTime" label="起始时间" width="160" show-overflow-tooltip />
        <el-table-column prop="endTime" label="结束时间" width="160" show-overflow-tooltip />
        <el-table-column label="操作" width="90" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="showDetail(row)">链路</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div class="pagination">
        <el-pagination v-model:current-page="page" v-model:page-size="size" :total="total"
          :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
          @current-change="loadChains" @size-change="loadChains" />
      </div>
    </div>

    <!-- 事件链明细：时间轴还原 -->
    <el-dialog v-model="detailVisible" title="跨设备事件链还原" width="860px" top="5vh">
      <el-descriptions v-if="detail.chain" :column="3" border size="small" style="margin-bottom:14px">
        <el-descriptions-item label="维度">{{ dimText(detail.chain.dimension) }}</el-descriptions-item>
        <el-descriptions-item label="主体">{{ detail.chain.dimKey }}</el-descriptions-item>
        <el-descriptions-item label="风险分">{{ detail.chain.riskScore }}</el-descriptions-item>
        <el-descriptions-item label="跨设备">{{ detail.chain.deviceCount }} 台</el-descriptions-item>
        <el-descriptions-item label="事件数">{{ detail.chain.eventCount }}</el-descriptions-item>
        <el-descriptions-item label="关联告警">{{ detail.chain.alertCount }}</el-descriptions-item>
      </el-descriptions>
      <el-timeline v-if="detail.nodes && detail.nodes.length">
        <el-timeline-item v-for="n in detail.nodes" :key="n.seq"
          :type="n.level >= 4 ? 'danger' : n.level >= 3 ? 'warning' : 'primary'"
          :timestamp="n.time" placement="top">
          <div class="chain-node">
            <div class="chain-node-head">
              <el-tag size="small" effect="dark" :class="'tag-level-' + n.level">{{ levelText(n.level) }}</el-tag>
              <b>{{ n.event }}</b>
              <el-tag size="small" type="info" effect="plain">{{ n.device }}</el-tag>
            </div>
            <div class="chain-node-meta">
              <span v-if="n.user">账号 {{ n.user }}</span>
              <span v-if="n.sourceIp">源 {{ n.sourceIp }}</span>
              <span v-if="n.destIp">目的 {{ n.destIp }}</span>
              <span v-if="n.vendor">{{ n.vendor }}</span>
            </div>
            <div class="chain-node-msg" v-if="n.message">{{ n.message }}</div>
          </div>
        </el-timeline-item>
      </el-timeline>
      <el-empty v-else description="暂无链路明细" />
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { correlationApi } from '@/api'

const query = reactive({ dimension: '', keyword: '', minLevel: null })
const tableData = ref([])
const total = ref(0)
const page = ref(1)
const size = ref(20)
const loading = ref(false)
const analyzing = ref(false)
const stats = ref({ total: 0, highRisk: 0, multiDevice: 0, last24h: 0 })
const detailVisible = ref(false)
const detail = ref({ chain: null, nodes: [] })

const dimText = (d) => ({ SOURCE_IP: '源IP', USER_NAME: '账号', DEST_IP: '目的IP' }[d] || d)
const levelText = (l) => ({ 5: '严重', 4: '高危', 3: '中危', 2: '低危', 1: '提示' }[l] || l)

async function loadStats() {
  try {
    const { data } = await correlationApi.statistics()
    if (data?.code === 200) stats.value = data.data
  } catch (e) { /* 静默 */ }
}

async function loadChains() {
  loading.value = true
  try {
    const { data } = await correlationApi.chains({ ...query, page: page.value, size: size.value })
    if (data?.code === 200) {
      tableData.value = data.data.list
      total.value = data.data.total
    }
  } finally {
    loading.value = false
  }
}

async function analyzeNow() {
  analyzing.value = true
  try {
    const { data } = await correlationApi.analyze(1)
    if (data?.code === 200) {
      ElMessage.success(`分析完成，新增事件链 ${data.data} 条`)
      page.value = 1
      await Promise.all([loadChains(), loadStats()])
    } else {
      ElMessage.error(data?.msg || '分析失败')
    }
  } finally {
    analyzing.value = false
  }
}

async function showDetail(row) {
  detailVisible.value = true
  try {
    const { data } = await correlationApi.detail(row.id)
    if (data?.code === 200) detail.value = data.data
  } catch (e) {
    ElMessage.error('加载明细失败')
  }
}

onMounted(() => { loadStats(); loadChains() })
</script>

<style scoped>
.chain-node { line-height: 1.6; }
.chain-node-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.chain-node-meta { color: var(--el-text-color-secondary); font-size: 12px; margin-top: 2px; display: flex; gap: 12px; flex-wrap: wrap; }
.chain-node-msg { font-size: 12px; color: var(--el-text-color-regular); background: var(--el-fill-color-lighter);
  border-radius: 4px; padding: 4px 8px; margin-top: 4px; word-break: break-all; }
</style>
