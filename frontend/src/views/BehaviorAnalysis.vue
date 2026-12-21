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
      <!-- 实体风险榜（R3） -->
      <el-tab-pane :label="`实体风险榜（${riskSummary.total} 实体）`" name="risk">
        <div class="risk-cards">
          <div class="risk-card">
            <span class="rc-label">实体总数</span><b>{{ riskSummary.total }}</b>
          </div>
          <div class="risk-card danger">
            <span class="rc-label">高危及以上</span><b>{{ riskSummary.highAndAbove }}</b>
          </div>
          <div class="risk-card danger">
            <span class="rc-label">严重（≥80）</span><b>{{ riskSummary.critical }}</b>
          </div>
          <div class="risk-card warn">
            <span class="rc-label">中危（40-59）</span><b>{{ riskSummary.medium }}</b>
          </div>
          <div class="risk-card">
            <span class="rc-label">最高分</span><b>{{ riskSummary.maxScore }}</b>
          </div>
          <div class="risk-card">
            <span class="rc-label">最近计算</span><b class="rc-time">{{ fmtTime(riskSummary.lastCalcTime) }}</b>
          </div>
        </div>
        <el-form :inline="true" class="tab-filter">
          <el-form-item>
            <el-button type="primary" icon="Cpu" :loading="recalcing" @click="recalcRisk">重新计算风险</el-button>
          </el-form-item>
          <el-form-item label="实体类型">
            <el-select v-model="rQuery.entityType" placeholder="全部" clearable style="width:120px" @change="doRiskSearch">
              <el-option label="用户" value="USER" />
              <el-option label="主机" value="HOST" />
              <el-option label="IP" value="IP" />
              <el-option label="资产" value="ASSET" />
            </el-select>
          </el-form-item>
          <el-form-item label="最低分">
            <el-input-number v-model="rQuery.minScore" :min="0" :max="100" :controls="false"
              placeholder="0-100" style="width:100px" @change="doRiskSearch" />
          </el-form-item>
          <el-form-item label="关键词">
            <el-input v-model="rQuery.keyword" placeholder="实体标识" clearable style="width:160px"
              @keyup.enter="doRiskSearch" @clear="doRiskSearch" />
          </el-form-item>
          <el-form-item>
            <el-button icon="Search" @click="doRiskSearch">查询</el-button>
            <el-button icon="Refresh" @click="loadRisk">刷新</el-button>
          </el-form-item>
        </el-form>
        <el-alert v-if="riskSummary.lastCalcTime === null" type="info" :closable="false" show-icon
          title="暂无风险快照：可点击「重新计算风险」立即生成，或等待定时任务（默认每 5 分钟）计算。" style="margin-bottom:10px" />
        <el-table :data="riskData" border stripe size="small" style="width:100%" v-loading="rLoading">
          <el-table-column type="index" label="#" width="50" align="center" />
          <el-table-column prop="entityType" label="类型" width="80" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="typeTag(row.entityType)" effect="plain">{{ typeText(row.entityType) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="entityValue" label="实体" min-width="140" show-overflow-tooltip />
          <el-table-column prop="riskScore" label="风险分" width="150" sortable>
            <template #default="{ row }">
              <el-progress :percentage="row.riskScore" :stroke-width="12" :color="scoreColor(row.riskScore)" />
            </template>
          </el-table-column>
          <el-table-column prop="riskLevel" label="等级" width="90" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="levelTag(row.riskLevel)">{{ levelText(row.riskLevel) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="告警" width="70" align="center">
            <template #default="{ row }">{{ fmtScore(row.alertScore) }}</template>
          </el-table-column>
          <el-table-column label="情报" width="70" align="center">
            <template #default="{ row }">{{ fmtScore(row.iocScore) }}</template>
          </el-table-column>
          <el-table-column label="行为" width="70" align="center">
            <template #default="{ row }">{{ fmtScore(row.behaviorScore) }}</template>
          </el-table-column>
          <el-table-column label="响应" width="70" align="center">
            <template #default="{ row }">{{ fmtScore(row.responseScore) }}</template>
          </el-table-column>
          <el-table-column label="传播" width="70" align="center">
            <template #default="{ row }">{{ fmtScore(row.propagationScore) }}</template>
          </el-table-column>
          <el-table-column prop="lastSignalTime" label="最近信号" width="160">
            <template #default="{ row }">{{ fmtTime(row.lastSignalTime) }}</template>
          </el-table-column>
          <el-table-column label="操作" width="90" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="showRiskDetail(row)">因子明细</el-button>
            </template>
          </el-table-column>
        </el-table>
        <div class="pagination">
          <el-pagination v-model:current-page="rPage" v-model:page-size="rSize" :total="rTotal"
            :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
            @current-change="loadRisk" @size-change="loadRisk" />
        </div>
      </el-tab-pane>

      <!-- UEBA 行为模型（R3） -->
      <el-tab-pane label="UEBA 行为模型" name="models">
        <el-form :inline="true" class="tab-filter">
          <el-form-item>
            <el-button type="primary" icon="MagicStick" :loading="uebaTraining" @click="trainUeba">训练 UEBA 模型</el-button>
          </el-form-item>
          <el-form-item>
            <el-button icon="Refresh" @click="loadModels">刷新</el-button>
          </el-form-item>
          <el-form-item>
            <span class="hint">训练产出模型状态并版本 +1；样本不足时进入 COLD_START，不产出告警</span>
          </el-form-item>
        </el-form>
        <el-table :data="models" border stripe size="small" style="width:100%" v-loading="mLoading">
          <el-table-column label="模型" min-width="190">
            <template #default="{ row }">
              <b>{{ row.modelName }}</b>
              <div class="model-code">{{ row.modelCode }}</div>
            </template>
          </el-table-column>
          <el-table-column prop="status" label="状态" width="120" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="modelStatusTag(row.status)">{{ modelStatusText(row.status) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="启用" width="80" align="center">
            <template #default="{ row }">
              <el-switch :model-value="row.enabled === 1" @change="(v) => toggleModel(row, v)" />
            </template>
          </el-table-column>
          <el-table-column prop="sampleCount" label="样本量" width="100" align="center" />
          <el-table-column prop="stateCount" label="状态数" width="90" align="center" />
          <el-table-column prop="version" label="版本" width="70" align="center" />
          <el-table-column prop="trainedAt" label="最近训练" width="160">
            <template #default="{ row }">{{ fmtTime(row.trainedAt) }}</template>
          </el-table-column>
          <el-table-column prop="trainedBy" label="训练人" width="100" />
          <el-table-column prop="remark" label="说明" min-width="200" show-overflow-tooltip />
          <el-table-column label="操作" width="90" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="showStates(row)">状态</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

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
              <el-option label="同伴组对比" value="PEER_GROUP" />
              <el-option label="时序基线(EWMA)" value="SEASONAL_EWMA" />
              <el-option label="首次出现关系" value="FIRST_SEEN" />
              <el-option label="稀有进程/端口" value="RARE_COMBO" />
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

    <el-drawer v-model="riskVisible" title="实体风险因子明细" size="760px">
      <template v-if="riskDetail.snapshot">
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="实体">
            {{ typeText(riskDetail.snapshot.entityType) }} / {{ riskDetail.snapshot.entityValue }}
          </el-descriptions-item>
          <el-descriptions-item label="综合风险分">
            <b>{{ riskDetail.snapshot.riskScore }}</b>（{{ levelText(riskDetail.snapshot.riskLevel) }}）
          </el-descriptions-item>
          <el-descriptions-item label="告警因子">
            {{ fmtScore(riskDetail.snapshot.alertScore) }}（{{ riskDetail.snapshot.alertCount }} 条）
          </el-descriptions-item>
          <el-descriptions-item label="情报因子">
            {{ fmtScore(riskDetail.snapshot.iocScore) }}（{{ riskDetail.snapshot.iocCount }} 条）
          </el-descriptions-item>
          <el-descriptions-item label="行为因子">
            {{ fmtScore(riskDetail.snapshot.behaviorScore) }}（{{ riskDetail.snapshot.anomalyCount }} 条）
          </el-descriptions-item>
          <el-descriptions-item label="响应因子">
            {{ fmtScore(riskDetail.snapshot.responseScore) }}（{{ riskDetail.snapshot.responseCount }} 次）
          </el-descriptions-item>
          <el-descriptions-item label="传播因子">
            {{ fmtScore(riskDetail.snapshot.propagationScore) }}
          </el-descriptions-item>
          <el-descriptions-item label="最近信号">{{ fmtTime(riskDetail.snapshot.lastSignalTime) }}</el-descriptions-item>
          <el-descriptions-item label="计算批次">{{ fmtTime(riskDetail.snapshot.calcTime) }}</el-descriptions-item>
        </el-descriptions>
        <h4 class="detail-title">因子贡献（按类型汇总，半衰期 {{ explain.halfLifeHours }} 小时）</h4>
        <el-table :data="explain.items || []" border size="small" style="width:100%">
          <el-table-column prop="label" label="因子" width="110" />
          <el-table-column prop="type" label="类型" width="110" />
          <el-table-column prop="rawScore" label="原始分" width="80" align="center" />
          <el-table-column prop="score" label="衰减后" width="80" align="center" />
          <el-table-column prop="count" label="条数" width="60" align="center" />
          <el-table-column prop="detail" label="明细" min-width="180" show-overflow-tooltip />
        </el-table>
        <h4 class="detail-title">权重口径</h4>
        <pre class="baseline-json">{{ pretty(explain.weights) }}</pre>
      </template>
    </el-drawer>

    <el-dialog v-model="statesVisible" :title="`模型状态 - ${statesCode}`" width="860px">
      <el-form :inline="true" class="tab-filter">
        <el-form-item label="关键词">
          <el-input v-model="statesKeyword" placeholder="主体或分桶" clearable style="width:180px"
            @keyup.enter="loadStates(1)" @clear="loadStates(1)" />
        </el-form-item>
        <el-form-item>
          <el-button icon="Search" @click="loadStates(1)">查询</el-button>
        </el-form-item>
      </el-form>
      <el-table :data="statesData" border size="small" max-height="420" v-loading="statesLoading">
        <el-table-column prop="entityType" label="主体类型" width="90" />
        <el-table-column prop="entityValue" label="主体" width="140" show-overflow-tooltip />
        <el-table-column prop="feature" label="特征" width="120" />
        <el-table-column prop="bucket" label="分桶" width="130" show-overflow-tooltip />
        <el-table-column prop="statMean" label="均值/次数" width="100" />
        <el-table-column prop="statVar" label="方差/总量" width="100" />
        <el-table-column prop="sampleCount" label="样本" width="80" />
        <el-table-column prop="lastTime" label="最近观测" min-width="150">
          <template #default="{ row }">{{ fmtTime(row.lastTime) }}</template>
        </el-table-column>
      </el-table>
      <div class="pagination">
        <el-pagination v-model:current-page="statesPage" v-model:page-size="statesSize" :total="statesTotal"
          :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next"
          @current-change="loadStates" @size-change="loadStates" />
      </div>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { behaviorApi, uebaApi } from '@/api'

const activeTab = ref('risk')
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

const dimText = (d) => ({
  LOGIN_HOUR: '登录时段', LOGIN_IP: '登录来源', OP_FREQ: '操作频率', TRAFFIC: '资产流量',
  PEER_GROUP: '同伴组对比', SEASONAL_EWMA: '时序基线(EWMA)', FIRST_SEEN: '首次出现关系', RARE_COMBO: '稀有进程/端口'
}[d] || d)

// ===== R3 实体风险榜 =====
const riskSummary = ref({ total: 0, critical: 0, high: 0, highAndAbove: 0, medium: 0, low: 0, maxScore: 0, lastCalcTime: null, byType: [] })
const rQuery = reactive({ entityType: '', minScore: null, keyword: '' })
const riskData = ref([])
const rTotal = ref(0)
const rPage = ref(1)
const rSize = ref(20)
const rLoading = ref(false)
const recalcing = ref(false)
const riskVisible = ref(false)
const riskDetail = ref({ snapshot: null })
const explain = ref({ items: [], weights: {}, halfLifeHours: null })

const typeText = (t) => ({ USER: '用户', HOST: '主机', IP: 'IP', ASSET: '资产' }[t] || t || '-')
const typeTag = (t) => ({ USER: 'primary', HOST: 'warning', IP: 'danger', ASSET: 'success' }[t] || 'info')
const levelText = (l) => ({ CRITICAL: '严重', HIGH: '高危', MEDIUM: '中危', LOW: '低危', INFO: '提示', NONE: '无' }[l] || l || '-')
const levelTag = (l) => ({ CRITICAL: 'danger', HIGH: 'danger', MEDIUM: 'warning', LOW: 'info', INFO: 'success' }[l] || 'info')
const scoreColor = (s) => (s >= 80 ? '#f56c6c' : s >= 60 ? '#e6a23c' : s >= 40 ? '#409eff' : '#909399')
const fmtScore = (v) => (v === null || v === undefined || Number(v) === 0 ? '-' : Number(v).toFixed(1))
const fmtTime = (s) => (s ? String(s).replace('T', ' ').slice(0, 19) : '-')

async function loadRiskSummary() {
  try {
    const { data } = await uebaApi.summary()
    if (data?.code === 200 && data.data) riskSummary.value = data.data
  } catch (e) { /* 静默，页面其余部分可用 */ }
}

async function loadRisk() {
  rLoading.value = true
  try {
    const params = { page: rPage.value, size: rSize.value }
    if (rQuery.entityType) params.entityType = rQuery.entityType
    if (rQuery.minScore !== null && rQuery.minScore !== undefined && rQuery.minScore !== '') params.minScore = rQuery.minScore
    if (rQuery.keyword && rQuery.keyword.trim()) params.keyword = rQuery.keyword.trim()
    const { data } = await uebaApi.entities(params)
    if (data?.code === 200) { riskData.value = data.data.list || []; rTotal.value = data.data.total || 0 }
  } finally { rLoading.value = false }
}

function doRiskSearch() {
  if (rPage.value !== 1) rPage.value = 1
  else loadRisk()
}

async function recalcRisk() {
  try {
    await ElMessageBox.confirm('将按当前配置的时间窗重算全部实体风险快照（读取窗口内告警/情报/行为/响应信号），继续？', '重新计算风险', { type: 'info' })
  } catch (e) { return }
  recalcing.value = true
  try {
    const { data } = await uebaApi.recalc()
    if (data?.code === 200) {
      const d = data.data || {}
      ElMessage.success(`重算完成：实体 ${d.entities ?? 0} 个，传播 ${d.propagatedTargets ?? 0} 个，耗时 ${d.durationMs ?? 0}ms`)
      await Promise.all([loadRiskSummary(), loadRisk()])
    } else ElMessage.error(data?.msg || '重算失败')
  } finally { recalcing.value = false }
}

async function showRiskDetail(row) {
  try {
    const { data } = await uebaApi.entity({ entityType: row.entityType, entityValue: row.entityValue })
    if (data?.code === 200 && data.data) {
      riskDetail.value = data.data
      explain.value = data.data.explain || { items: [], weights: {}, halfLifeHours: null }
      riskVisible.value = true
    } else ElMessage.error(data?.msg || '加载因子明细失败')
  } catch (e) { /* 拦截器提示 */ }
}

// ===== R3 UEBA 行为模型 =====
const models = ref([])
const mLoading = ref(false)
const uebaTraining = ref(false)
const statesVisible = ref(false)
const statesCode = ref('')
const statesKeyword = ref('')
const statesData = ref([])
const statesTotal = ref(0)
const statesPage = ref(1)
const statesSize = ref(20)
const statesLoading = ref(false)

const modelStatusText = (s) => ({ READY: '可检测', COLD_START: '冷启动', UNTRAINED: '未训练', FAILED: '失败' }[s] || s || '-')
const modelStatusTag = (s) => ({ READY: 'success', COLD_START: 'warning', UNTRAINED: 'info', FAILED: 'danger' }[s] || 'info')

async function loadModels() {
  mLoading.value = true
  try {
    const { data } = await uebaApi.models()
    if (data?.code === 200) models.value = data.data || []
  } finally { mLoading.value = false }
}

async function trainUeba() {
  uebaTraining.value = true
  try {
    const { data } = await uebaApi.train()
    if (data?.code === 200) {
      const list = data.data || []
      const ready = list.filter(x => x.status === 'READY').length
      ElMessage.success(`UEBA 模型训练完成：${ready}/${list.length} 可检测，其余进入冷启动`)
      await loadModels()
    } else ElMessage.error(data?.msg || '训练失败')
  } finally { uebaTraining.value = false }
}

async function toggleModel(row, enabled) {
  try {
    const { data } = await uebaApi.toggle(row.modelCode, enabled)
    if (data?.code === 200) {
      row.enabled = enabled ? 1 : 0
      ElMessage.success(enabled ? `已启用 ${row.modelCode}` : `已停用 ${row.modelCode}`)
    } else ElMessage.error(data?.msg || '操作失败')
  } catch (e) { /* 拦截器提示 */ }
}

async function showStates(row) {
  statesCode.value = row.modelCode
  statesKeyword.value = ''
  statesPage.value = 1
  statesVisible.value = true
  await loadStates(1)
}

async function loadStates(p) {
  if (p) statesPage.value = p
  statesLoading.value = true
  try {
    const params = { page: statesPage.value, size: statesSize.value }
    if (statesKeyword.value && statesKeyword.value.trim()) params.keyword = statesKeyword.value.trim()
    const { data } = await uebaApi.states(statesCode.value, params)
    if (data?.code === 200) { statesData.value = data.data.list || []; statesTotal.value = data.data.total || 0 }
  } finally { statesLoading.value = false }
}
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

onMounted(() => {
  loadSummary(); loadAnomalies(); loadBaselines()
  loadRiskSummary(); loadRisk(); loadModels()
})
</script>

<style scoped>
.tab-filter { margin-bottom: 8px; }
.baseline-json { font-size: 12px; line-height: 1.5; color: var(--el-text-color-regular);
  background: var(--el-fill-color-lighter); border-radius: 6px; padding: 12px; margin: 0;
  font-family: Consolas, Monaco, monospace; }
.risk-cards { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 10px; margin-bottom: 12px; }
.risk-card { background: var(--el-fill-color-light); border: 1px solid var(--el-border-color-lighter);
  border-radius: 8px; padding: 10px 12px; display: flex; flex-direction: column; gap: 4px; }
.risk-card b { font-size: 20px; line-height: 1.2; }
.risk-card.danger b { color: #f56c6c; }
.risk-card.warn b { color: #e6a23c; }
.risk-card .rc-label { font-size: 12px; color: var(--el-text-color-secondary); }
.risk-card .rc-time { font-size: 13px; font-weight: 500; }
.hint { font-size: 12px; color: var(--el-text-color-secondary); }
.model-code { font-size: 11px; color: var(--el-text-color-secondary); font-family: Consolas, Monaco, monospace; }
.detail-title { margin: 16px 0 8px; font-size: 13px; }
@media (max-width: 1100px) { .risk-cards { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
</style>
