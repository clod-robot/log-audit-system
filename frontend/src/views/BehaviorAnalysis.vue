<template>
  <div class="page-container">
    <div class="search-bar">
      <el-form :inline="true">
        <el-form-item>
          <el-button type="primary" icon="MagicStick" :loading="training" @click="trainNow">立即训练基线</el-button>
          <el-tag effect="plain" style="margin-left:8px">基线 {{ summary.baselineCount }} 条</el-tag>
          <el-tag type="danger" effect="plain">待处理异常 {{ summary.anomalyOpen }} 条</el-tag>
          <el-tag type="warning" effect="plain">高危偏离 {{ summary.anomalyHigh }} 条</el-tag>
          <el-tag type="info" effect="plain" v-if="summary.lastTrainTime">上次训练 {{ summary.lastTrainTime }}</el-tag>
        </el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="activeTab" class="table-card">
      <!-- 异常行为事件 -->
      <el-tab-pane :label="`异常行为事件（${summary.anomalyOpen} 待处理）`" name="anomalies">
        <el-form :inline="true" class="tab-filter">
          <el-form-item label="状态">
            <el-select v-model="aQuery.status" placeholder="全部" clearable style="width:130px" @change="loadAnomalies">
              <el-option label="未处理" :value="0" />
              <el-option label="已确认" :value="1" />
              <el-option label="误报忽略" :value="2" />
            </el-select>
          </el-form-item>
          <el-form-item label="偏离维度">
            <el-select v-model="aQuery.dimension" placeholder="全部" clearable style="width:150px" @change="loadAnomalies">
              <el-option label="登录时段" value="LOGIN_HOUR" />
              <el-option label="登录来源" value="LOGIN_IP" />
              <el-option label="操作频率" value="OP_FREQ" />
              <el-option label="资产流量" value="TRAFFIC" />
            </el-select>
          </el-form-item>
          <el-form-item>
            <el-button icon="Refresh" @click="loadAnomalies">刷新</el-button>
          </el-form-item>
        </el-form>
        <el-table :data="anomalyData" border stripe size="small" style="width:100%" v-loading="aLoading">
          <el-table-column prop="subjectKey" label="主体" width="150" show-overflow-tooltip />
          <el-table-column prop="subjectType" label="类型" width="80" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="row.subjectType === 'USER' ? 'primary' : 'warning'" effect="plain">
                {{ row.subjectType === 'USER' ? '用户' : '资产' }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="anomalyType" label="异常类型" width="160">
            <template #default="{ row }"><b>{{ row.anomalyType }}</b></template>
          </el-table-column>
          <el-table-column prop="dimension" label="维度" width="100" align="center">
            <template #default="{ row }">{{ dimText(row.dimension) }}</template>
          </el-table-column>
          <el-table-column prop="deviationScore" label="偏离分数" width="140">
            <template #default="{ row }">
              <el-progress :percentage="row.deviationScore" :stroke-width="10"
                :color="row.deviationScore >= 80 ? '#f56c6c' : row.deviationScore >= 60 ? '#e6a23c' : '#409eff'" />
            </template>
          </el-table-column>
          <el-table-column prop="actualValue" label="实际观测" min-width="180" show-overflow-tooltip />
          <el-table-column prop="expectedValue" label="基线期望" min-width="180" show-overflow-tooltip />
          <el-table-column prop="eventTime" label="事件时间" width="160" show-overflow-tooltip />
          <el-table-column prop="status" label="状态" width="90" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="['danger','success','info'][row.status]">
                {{ ['未处理','已确认','误报'][row.status] }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="140" fixed="right">
            <template #default="{ row }">
              <template v-if="row.status === 0">
                <el-button link type="primary" size="small" @click="handleAnomaly(row, 1)">确认</el-button>
                <el-button link type="info" size="small" @click="handleAnomaly(row, 2)">误报</el-button>
              </template>
            </template>
          </el-table-column>
        </el-table>
        <div class="pagination">
          <el-pagination v-model:current-page="aPage" v-model:page-size="aSize" :total="aTotal"
            :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
            @current-change="loadAnomalies" @size-change="loadAnomalies" />
        </div>
      </el-tab-pane>

      <!-- 行为基线 -->
      <el-tab-pane label="行为基线建模" name="baselines">
        <el-form :inline="true" class="tab-filter">
          <el-form-item label="主体类型">
            <el-select v-model="bQuery.subjectType" placeholder="全部" clearable style="width:130px" @change="loadBaselines">
              <el-option label="用户" value="USER" />
              <el-option label="资产" value="ASSET" />
            </el-select>
          </el-form-item>
          <el-form-item label="建模维度">
            <el-select v-model="bQuery.dimension" placeholder="全部" clearable style="width:150px" @change="loadBaselines">
              <el-option label="登录时段" value="LOGIN_HOUR" />
              <el-option label="登录来源" value="LOGIN_IP" />
              <el-option label="操作频率" value="OP_FREQ" />
              <el-option label="资产流量" value="TRAFFIC" />
            </el-select>
          </el-form-item>
          <el-form-item>
            <el-button icon="Refresh" @click="loadBaselines">刷新</el-button>
          </el-form-item>
        </el-form>
        <el-table :data="baselineData" border stripe size="small" style="width:100%" v-loading="bLoading">
          <el-table-column prop="subjectKey" label="主体" width="160" show-overflow-tooltip />
          <el-table-column prop="subjectType" label="类型" width="80" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="row.subjectType === 'USER' ? 'primary' : 'warning'" effect="plain">
                {{ row.subjectType === 'USER' ? '用户' : '资产' }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="dimension" label="建模维度" width="110" align="center">
            <template #default="{ row }">{{ dimText(row.dimension) }}</template>
          </el-table-column>
          <el-table-column prop="sampleCount" label="样本量" width="100" sortable align="center" />
          <el-table-column label="基线参数" min-width="200">
            <template #default="{ row }">
              <span v-if="row.meanValue !== null && row.meanValue !== undefined">
                均值 {{ row.meanValue.toFixed(1) }} ± {{ (row.stdValue || 0).toFixed(1) }}（偏离阈值 3σ）
              </span>
              <span v-else>直方图/分布模型</span>
            </template>
          </el-table-column>
          <el-table-column prop="lastTrainTime" label="最后训练" width="160" show-overflow-tooltip />
          <el-table-column label="操作" width="90" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="showBaseline(row)">查看</el-button>
            </template>
          </el-table-column>
        </el-table>
        <div class="pagination">
          <el-pagination v-model:current-page="bPage" v-model:page-size="bSize" :total="bTotal"
            :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
            @current-change="loadBaselines" @size-change="loadBaselines" />
        </div>
      </el-tab-pane>
    </el-tabs>

    <el-dialog v-model="baseVisible" title="基线明细" width="700px">
      <el-descriptions :column="2" border size="small" style="margin-bottom:12px">
        <el-descriptions-item label="主体">{{ baseDetail.subjectKey }}</el-descriptions-item>
        <el-descriptions-item label="维度">{{ dimText(baseDetail.dimension) }}</el-descriptions-item>
        <el-descriptions-item label="样本量">{{ baseDetail.sampleCount }}</el-descriptions-item>
        <el-descriptions-item label="最后训练">{{ baseDetail.lastTrainTime }}</el-descriptions-item>
      </el-descriptions>
      <el-scrollbar max-height="380px">
        <pre class="baseline-json">{{ pretty(baseDetail.baselineJson) }}</pre>
      </el-scrollbar>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { behaviorApi } from '@/api'

const activeTab = ref('anomalies')
const summary = ref({ baselineCount: 0, anomalyOpen: 0, anomalyHigh: 0, lastTrainTime: null })
const training = ref(false)

const aQuery = reactive({ status: null, dimension: '' })
const anomalyData = ref([])
const aTotal = ref(0)
const aPage = ref(1)
const aSize = ref(20)
const aLoading = ref(false)

const bQuery = reactive({ subjectType: '', dimension: '' })
const baselineData = ref([])
const bTotal = ref(0)
const bPage = ref(1)
const bSize = ref(20)
const bLoading = ref(false)

const baseVisible = ref(false)
const baseDetail = ref({})

const dimText = (d) => ({ LOGIN_HOUR: '登录时段', LOGIN_IP: '登录来源', OP_FREQ: '操作频率', TRAFFIC: '资产流量' }[d] || d)
const pretty = (s) => { try { return JSON.stringify(JSON.parse(s || '{}'), null, 2) } catch (e) { return s || '' } }

async function loadSummary() {
  try {
    const { data } = await behaviorApi.summary()
    if (data?.code === 200) summary.value = data.data
  } catch (e) { /* 静默 */ }
}

async function loadAnomalies() {
  aLoading.value = true
  try {
    const { data } = await behaviorApi.anomalies({ ...aQuery, page: aPage.value, size: aSize.value })
    if (data?.code === 200) { anomalyData.value = data.data.list; aTotal.value = data.data.total }
  } finally { aLoading.value = false }
}

async function loadBaselines() {
  bLoading.value = true
  try {
    const { data } = await behaviorApi.baselines({ ...bQuery, page: bPage.value, size: bSize.value })
    if (data?.code === 200) { baselineData.value = data.data.list; bTotal.value = data.data.total }
  } finally { bLoading.value = false }
}

async function trainNow() {
  training.value = true
  try {
    const { data } = await behaviorApi.train()
    if (data?.code === 200) {
      ElMessage.success(`基线训练完成，更新 ${data.data} 条`)
      await Promise.all([loadSummary(), loadBaselines()])
    } else ElMessage.error(data?.msg || '训练失败')
  } finally { training.value = false }
}

async function handleAnomaly(row, status) {
  const action = status === 1 ? '确认该异常为真实风险' : '标记该异常为误报'
  try {
    await ElMessageBox.confirm(`${action}？`, '异常处置', { type: 'warning' })
  } catch (e) { return }
  const { data } = await behaviorApi.handle(row.id, status)
  if (data?.code === 200) {
    ElMessage.success('处置完成')
    row.status = status
    loadSummary()
  } else ElMessage.error(data?.msg || '处置失败')
}

async function showBaseline(row) {
  try {
    const { data } = await behaviorApi.baselineDetail(row.id)
    if (data?.code === 200) { baseDetail.value = data.data; baseVisible.value = true }
  } catch (e) { ElMessage.error('加载基线明细失败') }
}

onMounted(() => { loadSummary(); loadAnomalies(); loadBaselines() })
</script>

<style scoped>
.tab-filter { margin-bottom: 8px; }
.baseline-json { font-size: 12px; line-height: 1.5; color: var(--el-text-color-regular);
  background: var(--el-fill-color-lighter); border-radius: 6px; padding: 12px; margin: 0;
  font-family: Consolas, Monaco, monospace; }
</style>
