<template>
  <div class="dash-screen">
    <!-- 大屏标题 -->
    <div class="dash-header">
      <div class="header-side left">
        <span class="pulse-dot"></span>
        <span class="sse-status" :class="{ online: sseStatus.connected, offline: !sseStatus.connected }">
          <span class="sse-full">{{ sseStatus.connected ? 'SSE 实时推送已连接' : (sseStatus.retrying ? '重连中...' : '连接中...') }}</span>
          <span class="sse-short">{{ sseStatus.connected ? 'SSE 在线' : (sseStatus.retrying ? '重连中' : '连接中') }}</span>
        </span>
        <span class="sep hide-sm">|</span>
        <span class="hide-sm">250+品牌 / 5000+日志格式</span>
      </div>
      <div class="dash-title">日志审计与安全态势感知中心</div>
      <div class="header-side right">
        <span class="header-clock hide-sm">{{ currentTime }}</span>
        <el-button size="small" text style="color:#7ab0ff" @click="$router.push('/')">返回控制台</el-button>
      </div>
    </div>

    <!-- 核心指标 -->
    <el-row :gutter="16" class="metric-row">
      <el-col :xs="12" :sm="8" :md="4" v-for="m in metrics" :key="m.label">
        <div class="metric-box">
          <div class="metric-icon" :style="{ background: m.gradient }">
            <el-icon :size="24"><component :is="m.icon" /></el-icon>
          </div>
          <div class="metric-content">
            <div class="metric-value">{{ m.value }}</div>
            <div class="metric-label">{{ m.label }}</div>
          </div>
        </div>
      </el-col>
    </el-row>

    <el-row :gutter="16" class="chart-row">
      <!-- 日志趋势 -->
      <el-col :xs="24" :md="16">
        <div class="dash-panel">
          <div class="dash-panel-title">
            <el-icon><TrendCharts /></el-icon> 日志与告警趋势（近24小时）
            <el-tag size="small" effect="dark" type="success" style="margin-left:auto">实时</el-tag>
          </div>
          <div ref="trendChart" class="chart chart-trend"></div>
        </div>
      </el-col>
      <!-- 威胁等级分布 -->
      <el-col :xs="24" :md="8">
        <div class="dash-panel">
          <div class="dash-panel-title"><el-icon><PieChart /></el-icon> 威胁等级分布</div>
          <div ref="threatChart" class="chart chart-pie"></div>
        </div>
      </el-col>
    </el-row>

    <el-row :gutter="16" class="chart-row">
      <!-- 攻击类型 TOP -->
      <el-col :xs="24" :md="8">
        <div class="dash-panel">
          <div class="dash-panel-title"><el-icon><DataAnalysis /></el-icon> 攻击类型分布</div>
          <div ref="attackChart" class="chart chart-bar"></div>
        </div>
      </el-col>
      <!-- 来源地理分布 -->
      <el-col :xs="24" :md="8">
        <div class="dash-panel">
          <div class="dash-panel-title"><el-icon><Location /></el-icon> 攻击来源 TOP</div>
          <div ref="geoChart" class="chart chart-bar"></div>
        </div>
      </el-col>
      <!-- 实时告警滚动（SSE 推送） -->
      <el-col :xs="24" :md="8">
        <div class="dash-panel">
          <div class="dash-panel-title">
            <el-icon><Bell /></el-icon> 实时告警
            <el-tag type="danger" size="small" effect="dark" style="margin-left:auto">{{ alerts.length }}</el-tag>
          </div>
          <div class="alert-scroll">
            <transition-group name="alert-slide">
              <div class="alert-item" v-for="a in alerts" :key="a.id">
                <span class="alert-level" :class="'lvl-' + a.threatLevel">{{ levelText(a.threatLevel) }}</span>
                <span class="alert-title">{{ a.alertTitle }}</span>
                <span class="alert-ip">{{ a.sourceIp }}</span>
                <span class="alert-time">{{ a.eventTime ? String(a.eventTime).replace('T',' ').slice(11, 19) : '' }}</span>
              </div>
            </transition-group>
          </div>
        </div>
      </el-col>
    </el-row>

    <!-- 多维综合态势：日志留存 / 资产等保 / 告警处置 / 合规得分（四卡片等宽等高） -->
    <el-row :gutter="16" class="chart-row situation-row">
      <el-col :xs="24" :md="6">
        <div class="dash-panel">
          <div class="dash-panel-title"><el-icon><Files /></el-icon> 日志留存状态</div>
          <div class="situation-kpis">
            <div><span>留存天数</span><b>{{ situation.log?.retainedDays ?? 0 }}<small>天</small></b></div>
            <div><span>归档记录</span><b>{{ formatNum(situation.log?.archivedRecords) }}</b></div>
            <div><span>压缩率</span><b>{{ situation.log?.compressionRatio ?? 0 }}<small>%</small></b></div>
          </div>
          <div ref="retentionChart" class="chart chart-situation"></div>
        </div>
      </el-col>
      <el-col :xs="24" :md="6">
        <div class="dash-panel">
          <div class="dash-panel-title"><el-icon><Monitor /></el-icon> 资产等保定级</div>
          <div ref="levelChart" class="chart chart-situation"></div>
        </div>
      </el-col>
      <el-col :xs="24" :md="6">
        <div class="dash-panel">
          <div class="dash-panel-title"><el-icon><Bell /></el-icon> 告警处置态势</div>
          <div ref="handlingChart" class="chart chart-situation"></div>
        </div>
      </el-col>
      <el-col :xs="24" :md="6">
        <div class="dash-panel">
          <div class="dash-panel-title"><el-icon><CircleCheck /></el-icon> 合规与报表</div>
          <div class="compliance-list">
            <div class="compliance-item" v-for="c in situation.compliance?.latest || []" :key="c.standardCode">
              <span>{{ c.standardCode }}</span>
              <el-progress :percentage="Number(c.score || 0)" :stroke-width="8"
                :color="Number(c.score) >= 80 ? '#4caf50' : Number(c.score) >= 60 ? '#ffb74d' : '#ef5350'" />
              <small>{{ c.score ?? 0 }}分</small>
            </div>
            <div class="compliance-empty" v-if="!(situation.compliance?.latest || []).length">暂无评估快照</div>
            <div class="report-foot">报表模板 <b>{{ situation.report?.templateCount ?? 0 }}</b> · 已生成 <b>{{ situation.report?.generatedCount ?? 0 }}</b></div>
          </div>
        </div>
      </el-col>
    </el-row>

    <!-- 服务器系统资源（SSE 推送，后端 10s 采集缓存） -->
    <el-row :gutter="16" class="chart-row">
      <el-col :span="24">
        <div class="dash-panel sys-panel">
          <div class="dash-panel-title">
            <el-icon><Monitor /></el-icon> 服务器系统资源（CPU / 内存 / 磁盘 实时推送）
            <span class="sys-threshold">告警阈值：CPU 85% · 内存 90% · 磁盘 90%</span>
          </div>
          <div v-if="!sys.cpu" class="sys-empty">等待 SSE 推送系统资源数据（采集周期 10 秒）…</div>
          <el-row :gutter="16" v-else>
            <el-col :xs="24" :md="8">
              <div class="sys-card">
                <div class="sys-card-head">
                  <span class="sys-icon cpu"><el-icon><Cpu /></el-icon></span>
                  <div>
                    <div class="sys-name">CPU</div>
                    <div class="sys-sub">{{ sys.cpu.cores }} 核 · 负载均值 {{ sys.cpu.loadAvg ?? '-' }}</div>
                  </div>
                  <span class="sys-pct" :class="pctClass(sys.cpu.pct)">{{ sys.cpu.pct }}%</span>
                </div>
                <el-progress :percentage="clampPct(sys.cpu.pct)" :stroke-width="12"
                  :color="pctColor(sys.cpu.pct)" />
              </div>
            </el-col>
            <el-col :xs="24" :md="8">
              <div class="sys-card">
                <div class="sys-card-head">
                  <span class="sys-icon mem"><el-icon><Coin /></el-icon></span>
                  <div>
                    <div class="sys-name">内存</div>
                    <div class="sys-sub">{{ sys.mem.usedGb }} GB / {{ sys.mem.totalGb }} GB</div>
                  </div>
                  <span class="sys-pct" :class="pctClass(sys.mem.pct)">{{ sys.mem.pct }}%</span>
                </div>
                <el-progress :percentage="clampPct(sys.mem.pct)" :stroke-width="12"
                  :color="pctColor(sys.mem.pct)" />
              </div>
            </el-col>
            <el-col :xs="24" :md="8">
              <div class="sys-card">
                <div class="sys-card-head">
                  <span class="sys-icon disk"><el-icon><Files /></el-icon></span>
                  <div>
                    <div class="sys-name">磁盘分区</div>
                    <div class="sys-sub">{{ (sys.disks || []).length }} 个数据分区</div>
                  </div>
                  <span class="sys-pct" :class="pctClass(maxDiskPct)">{{ maxDiskPct }}%</span>
                </div>
                <div class="disk-row" v-for="d in sys.disks || []" :key="d.mount">
                  <span class="disk-mount" :title="`${d.mount} · ${d.type} · 共 ${d.totalGb} GB`">{{ shortMount(d.mount) }}</span>
                  <div class="disk-bar">
                    <el-progress :percentage="clampPct(d.pct)" :stroke-width="8"
                      :color="pctColor(d.pct)" />
                  </div>
                  <span class="disk-pct" :class="pctClass(d.pct)">{{ d.pct }}%</span>
                </div>
              </div>
            </el-col>
          </el-row>
        </div>
      </el-col>
    </el-row>

    <!-- 并发性能监控条（SSE 推送） -->
    <el-row :gutter="16" class="chart-row">
      <el-col :span="24">
        <div class="dash-panel runtime-panel">
          <div class="dash-panel-title"><el-icon><Cpu /></el-icon> 后端并发运行时（虚拟线程 + 无锁缓冲）</div>
          <el-row :gutter="12">
            <el-col :xs="12" :sm="8" :md="4" v-for="r in runtimeItems" :key="r.label">
              <div class="runtime-item">
                <div class="rt-label">{{ r.label }}</div>
                <div class="rt-value">{{ r.value }}</div>
                <div class="rt-desc">{{ r.desc }}</div>
              </div>
            </el-col>
          </el-row>
        </div>
      </el-col>
    </el-row>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onUnmounted, nextTick } from 'vue'
import * as echarts from 'echarts'
import { connectSSE } from '@/utils/sse'
import { USE_MOCK } from '@/api/request'
import { dashboardApi, alertApi, situationApi } from '@/api'
import {
  overview as mockOverview, threatLevelDistribution, geoDistribution, allAlerts
} from '@/mock/data'

const currentTime = ref('')
let timeTimer = null
let situationTimer = null
const sseController = ref(null)
const sseStatus = reactive({ connected: false, retrying: false })

// 响应式数据（由 SSE 推送更新）；真实模式不使用模拟数据兜底
const emptyOverview = { totalLogs: 0, todayLogs: 0, totalAlerts: 0, pendingAlerts: 0, onlineAssets: 0, assetCount: 0, ruleCount: 0 }
const overviewData = ref(USE_MOCK ? { ...mockOverview } : { ...emptyOverview })
const trendData = ref(null)
const attackData = ref([])
const alerts = ref(USE_MOCK ? [...allAlerts.slice(0, 12)] : [])
const runtimeData = ref({ metrics: {}, pools: {} })
/** SSE runtime.system：服务器 CPU/内存/磁盘 快照（后端 10s 采集缓存） */
const sys = computed(() => runtimeData.value.system || {})
const situation = ref({})

let sseClient = null
const trendChart = ref(), threatChart = ref(), attackChart = ref(), geoChart = ref()
const retentionChart = ref(), levelChart = ref(), handlingChart = ref()
const charts = []

const metrics = computed(() => [
  { label: '日志总量', value: formatNum(overviewData.value.totalLogs), icon: 'Document', gradient: 'linear-gradient(135deg,#1a56db,#409eff)' },
  { label: '今日新增', value: formatNum(overviewData.value.todayLogs), icon: 'TrendCharts', gradient: 'linear-gradient(135deg,#009688,#4caf50)' },
  { label: '安全告警', value: formatNum(overviewData.value.totalAlerts), icon: 'Bell', gradient: 'linear-gradient(135deg,#ff7d00,#ffb74d)' },
  { label: '待处置', value: overviewData.value.pendingAlerts, icon: 'Warning', gradient: 'linear-gradient(135deg,#d93026,#ef5350)' },
  { label: '在线资产', value: `${overviewData.value.onlineAssets}/${overviewData.value.assetCount}`, icon: 'Monitor', gradient: 'linear-gradient(135deg,#7b1fa2,#ba68c8)' },
  { label: '检测规则', value: overviewData.value.ruleCount, icon: 'SetUp', gradient: 'linear-gradient(135deg,#00838f,#26c6da)' }
])

const runtimeItems = computed(() => {
  const m = runtimeData.value.metrics || {}
  const p = runtimeData.value.pools || {}
  return [
    { label: '接收日志(累计)', value: formatNum(m['logs.received'] || 0), desc: 'RingBuffer 无锁入队', icon: 'Cpu' },
    { label: '触发告警', value: formatNum(m['alerts.raised'] || 0), desc: '有界线程池评估', icon: 'Bell' },
    { label: '落库日志', value: formatNum(m['logs.persisted'] || 0), desc: '批量攒批刷盘 200ms', icon: 'Coin' },
    { label: '解析线程池', value: p.parse?.active ?? '-', desc: `队列 ${p.parse?.queue ?? '-'} · CPU并行`, icon: 'Operation' },
    { label: '压缩/写入', value: p.write || '虚拟线程', desc: '字典编码 30x 压缩', icon: 'Files' },
    { label: 'SSE连接数', value: p.sseClients ?? '实时', desc: '服务端主动推送', icon: 'Connection' }
  ]
})

const levelText = (l) => ({5:'严重',4:'高危',3:'中危',2:'低危',1:'信息'}[l] || '未知')
const formatNum = (n) => typeof n === 'number' ? n.toLocaleString() : n

// ---------- 系统资源展示辅助 ----------
const maxDiskPct = computed(() =>
  (sys.value.disks || []).reduce((mx, d) => Math.max(mx, Number(d.pct) || 0), 0).toFixed(1))
const clampPct = (v) => Math.min(100, Math.max(0, Number(v) || 0))
const pctColor = (v) => v >= 90 ? '#ef5350' : v >= 80 ? '#ffb74d' : '#4caf50'
const pctClass = (v) => v >= 90 ? 'danger' : v >= 80 ? 'warn' : 'ok'
/** 后端 mount 形如 "/ (/dev/mapper/ubuntu--vg-ubuntu--lv)"，展示只取挂载路径 */
const shortMount = (m) => String(m || '').split(' (')[0] || m

function updateTime() {
  const d = new Date()
  const week = ['日','一','二','三','四','五','六'][d.getDay()]
  currentTime.value = `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')} 周${week} ${String(d.getHours()).padStart(2,'0')}:${String(d.getMinutes()).padStart(2,'0')}:${String(d.getSeconds()).padStart(2,'0')}`
}

// ---------- ECharts ----------
const axisStyle = {
  axisLine: { lineStyle: { color: 'rgba(122,176,255,0.3)' } },
  axisLabel: { color: '#8fa8d4', fontSize: 11 },
  splitLine: { lineStyle: { color: 'rgba(122,176,255,0.08)' } }
}

function initCharts() {
  const c1 = echarts.init(trendChart.value)
  charts.push(c1)
  const c2 = echarts.init(threatChart.value)
  c2.setOption({
    tooltip: { trigger:'item', backgroundColor:'#102449', borderColor:'#409eff', textStyle:{color:'#fff'} },
    legend: { orient:'vertical', right:8, top:'center', textStyle:{color:'#8fa8d4',fontSize:11} },
    series: [{ type:'pie', radius:['42%','68%'], center:['35%','50%'], data: USE_MOCK ? threatLevelDistribution : [],
      label:{color:'#c8d6f5',formatter:'{b}\n{d}%'}, itemStyle:{borderColor:'#0a1633',borderWidth:2} }]
  })
  charts.push(c2)
  charts.push(echarts.init(attackChart.value))
  charts.push(echarts.init(geoChart.value))
  charts.push(echarts.init(retentionChart.value))
  charts.push(echarts.init(levelChart.value))
  charts.push(echarts.init(handlingChart.value))
  pieLayout()
}

/** 饼图在窄屏切换为水平图例 + 居中，避免右侧图例挤压扇形 */
function pieLayout() {
  const compact = window.innerWidth < 992
  charts[1]?.setOption({
    legend: compact
      ? { orient: 'horizontal', bottom: 0, left: 'center', itemWidth: 10, itemHeight: 8, textStyle: { color: '#8fa8d4', fontSize: 10 } }
      : { orient: 'vertical', right: 8, top: 'center', textStyle: { color: '#8fa8d4', fontSize: 11 } },
    series: [{
      radius: compact ? ['34%', '55%'] : ['42%', '68%'],
      center: compact ? ['50%', '42%'] : ['35%', '50%']
    }]
  })
}

function renderTrend() {
  const t = trendData.value
  if (!t) return
  charts[0].setOption({
    tooltip: { trigger:'axis', backgroundColor:'#102449', borderColor:'#409eff', textStyle:{color:'#fff'} },
    legend: { data:['日志量','告警量'], textStyle:{color:'#8fa8d4'}, top:0 },
    grid: { left:50, right:20, top:36, bottom:28 },
    xAxis: { type:'category', data:t.times, ...axisStyle },
    yAxis: [ {type:'value',name:'日志',...axisStyle}, {type:'value',name:'告警',...axisStyle,splitLine:{show:false}} ],
    series: [
      { name:'日志量', type:'line', smooth:true, symbol:'none', data:t.logValues,
        lineStyle:{color:'#409eff',width:2},
        areaStyle:{color:new echarts.graphic.LinearGradient(0,0,0,1,[{offset:0,color:'rgba(64,158,255,0.4)'},{offset:1,color:'rgba(64,158,255,0.02)'}]) } },
      { name:'告警量', type:'bar', yAxisIndex:1, data:t.alertValues,
        itemStyle:{color:'rgba(255,125,0,0.75)',borderRadius:[3,3,0,0]}, barMaxWidth:10 }
    ]
  })
}

function renderAttack(data) {
  const ad = [...data].sort((a,b)=>a.value-b.value)
  charts[2].setOption({
    tooltip: { trigger:'axis', axisPointer:{type:'shadow'}, backgroundColor:'#102449', borderColor:'#409eff', textStyle:{color:'#fff'} },
    grid: { left:76, right:30, top:10, bottom:20 },
    xAxis: { type:'value', ...axisStyle },
    yAxis: { type:'category', data:ad.map(x=>x.name), ...axisStyle },
    series: [{ type:'bar', data:ad.map(x=>({value:x.value,itemStyle:{color:x.level>=5?'#ef5350':x.level>=4?'#ff9800':'#42a5f5',borderRadius:[0,4,4,0]}})),
      barWidth:12, label:{show:true,position:'right',color:'#8fa8d4',fontSize:10} }]
  })
}

function renderGeo(data = []) {
  const gd = [...data].sort((a,b)=>a.value-b.value)
  charts[3].setOption({
    tooltip: { trigger:'axis', axisPointer:{type:'shadow'}, backgroundColor:'#102449', borderColor:'#409eff', textStyle:{color:'#fff'} },
    grid: { left:60, right:30, top:10, bottom:20 },
    xAxis: { type:'value', ...axisStyle },
    yAxis: { type:'category', data:gd.map(x=>x.name), ...axisStyle },
    series: [{ type:'bar', data:gd.map(x=>x.value), barWidth:12,
      itemStyle:{color:new echarts.graphic.LinearGradient(0,0,1,0,[{offset:0,color:'#1a56db'},{offset:1,color:'#409eff'}]),borderRadius:[0,4,4,0]},
      label:{show:true,position:'right',color:'#8fa8d4',fontSize:10} }]
  })
}

/** 多维态势：日志留存趋势 / 等保定级分布 / 告警处置环形图 */
function renderSituation(s) {
  if (!s) return
  const trend = s.log?.retentionTrend || []
  charts[4]?.setOption({
    tooltip: { trigger: 'axis', backgroundColor: '#102449', borderColor: '#409eff', textStyle: { color: '#fff' } },
    grid: { left: 46, right: 12, top: 12, bottom: 22 },
    xAxis: { type: 'category', data: trend.map(x => x.day), ...axisStyle },
    yAxis: { type: 'value', ...axisStyle },
    series: [{ type: 'line', smooth: true, symbol: 'none', data: trend.map(x => x.cnt),
      lineStyle: { color: '#26c6da', width: 2 },
      areaStyle: { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
        { offset: 0, color: 'rgba(38,198,218,0.35)' }, { offset: 1, color: 'rgba(38,198,218,0.02)' }]) } }]
  })
  const levels = s.asset?.levelDistribution || []
  charts[5]?.setOption({
    tooltip: { trigger: 'axis', backgroundColor: '#102449', borderColor: '#409eff', textStyle: { color: '#fff' } },
    grid: { left: 46, right: 16, top: 12, bottom: 22 },
    xAxis: { type: 'category', data: levels.map(x => x.name), ...axisStyle },
    yAxis: { type: 'value', ...axisStyle },
    series: [{ type: 'bar', barMaxWidth: 26, data: levels.map(x => x.cnt),
      itemStyle: { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
        { offset: 0, color: '#409eff' }, { offset: 1, color: '#1a56db' }]), borderRadius: [4, 4, 0, 0] } }]
  })
  const hd = s.alert?.handlingDistribution || []
  const colors = ['#ef5350', '#ffb74d', '#4caf50']
  charts[6]?.setOption({
    tooltip: { trigger: 'item', backgroundColor: '#102449', borderColor: '#409eff', textStyle: { color: '#fff' } },
    legend: { bottom: 0, textStyle: { color: '#8fa8d4', fontSize: 10 } },
    series: [{ type: 'pie', radius: ['38%', '62%'], center: ['50%', '42%'],
      data: hd.map((x, i) => ({ name: { PENDING: '待处置', PROCESSING: '处置中', CLOSED: '已闭环' }[x.status] || x.status,
        value: x.cnt, itemStyle: { color: colors[i] } })),
      label: { color: '#c8d6f5', formatter: '{b}\n{d}%' }, itemStyle: { borderColor: '#0a1633', borderWidth: 2 } }]
  })
}

function handleResize() {
  charts.forEach(c => c?.resize())
  pieLayout()
}

// ---------- 首屏真实数据 ----------
async function loadInitialData() {
  const [ov, tr, dist, types, geo, alertPage, sit] = await Promise.allSettled([
    dashboardApi.overview(),
    dashboardApi.trend(24),
    dashboardApi.distribution(),
    dashboardApi.attackTypes(),
    dashboardApi.geo(),
    alertApi.page({}, 1, 12),
    situationApi.all()
  ])
  if (ov.status === 'fulfilled' && ov.value?.data) overviewData.value = ov.value.data
  if (tr.status === 'fulfilled') {
    const t = tr.value?.data
    if (t) {
      trendData.value = {
        times: t.times || [],
        logValues: t.logValues || [],
        alertValues: t.alertValues || []
      }
      renderTrend()
    }
  }
  if (dist.status === 'fulfilled') {
    const d = dist.value?.data?.distribution || []
    charts[1]?.setOption({ series: [{ data: d.map(x => ({ name: x.name, value: x.value })) }] })
  }
  if (types.status === 'fulfilled') {
    const d = types.value?.data?.attackTypes || []
    attackData.value = d
    renderAttack(d)
  }
  if (geo.status === 'fulfilled') renderGeo(geo.value?.data?.geo || [])
  if (alertPage.status === 'fulfilled') alerts.value = alertPage.value?.data?.list || []
  if (sit.status === 'fulfilled' && sit.value?.data) {
    situation.value = sit.value.data
    renderSituation(situation.value)
  }
}

/** 多维态势低频刷新（60 秒），不随 SSE 高频推送 */
async function loadSituation() {
  try {
    const res = await situationApi.all()
    if (res?.data) { situation.value = res.data; renderSituation(res.data) }
  } catch (e) { /* 轮询失败静默，下次重试 */ }
}

// ---------- SSE 连接 ----------
function startSSE() {
  sseClient = connectSSE('/api/sse/dashboard', {
    onStatus(status) { Object.assign(sseStatus, status) },
    dashboard(data) {
      if (data.overview) overviewData.value = data.overview
      if (data.trend) { trendData.value = data.trend; renderTrend() }
      if (data.distribution) {
        // 威胁等级环形图
        charts[1]?.setOption({
          series: [{ data: data.distribution.map(x => ({ name: x.name, value: x.value })) }]
        })
      }
      if (data.attackTypes) {
        attackData.value = data.attackTypes
        renderAttack(data.attackTypes)
      }
      if (data.geo) renderGeo(data.geo)
      if (data.runtime) runtimeData.value = data.runtime
    },
    alert(a) {
      if (!a) return
      alerts.value.unshift(a)
      if (alerts.value.length > 12) alerts.value.pop()
    }
  })
}

onMounted(async () => {
  updateTime()
  timeTimer = setInterval(updateTime, 1000)
  await nextTick()
  initCharts()
  // 首屏数据：Mock 模式使用本地数据，真实模式直接拉取接口，避免展示模拟数据
  if (USE_MOCK) {
    const mock = await import('@/mock/data')
    trendData.value = mock.logTrend(24)
    renderTrend()
    renderAttack(mock.attackDistribution)
    renderGeo(mock.geoDistribution)
    charts[1]?.setOption({ series: [{ data: mock.threatLevelDistribution }] })
  } else {
    await loadInitialData()
  }
  startSSE()
  if (!USE_MOCK) {
    loadSituation()
    situationTimer = setInterval(loadSituation, 60000)
  }
  window.addEventListener('resize', handleResize)
})

onUnmounted(() => {
  clearInterval(timeTimer)
  clearInterval(situationTimer)
  sseClient?.close()
  window.removeEventListener('resize', handleResize)
  charts.forEach(c => c?.dispose())
})
</script>

<style scoped>
.dash-screen { padding: 0 0 20px; }
.dash-header {
  min-height: 64px; display: flex; align-items: center; justify-content: space-between;
  gap: 12px; flex-wrap: wrap; padding: 0 24px;
  background: linear-gradient(90deg, rgba(16,36,74,0.9), rgba(26,86,219,0.3), rgba(16,36,74,0.9));
  border-bottom: 1px solid rgba(64,158,255,0.3); margin-bottom: 16px;
}
.dash-title { font-size: clamp(16px, 2vw, 22px); font-weight: 700; color: #e8f0ff;
  letter-spacing: clamp(0px, 0.3vw, 2px); text-shadow: 0 0 18px rgba(64,158,255,0.6); white-space: nowrap; }
.header-side { font-size: 12px; color: #7ab0ff; display: flex; align-items: center; gap: 10px; min-width: 0; }
.header-side.right { justify-content: flex-end; }
.sse-short { display: none; }
.sep { color: rgba(122,176,255,0.3); }
.sse-status { font-weight: 600; }
.sse-status.online { color: #67c23a; text-shadow: 0 0 8px rgba(103,194,58,0.5); }
.sse-status.offline { color: #f5c518; }
.pulse-dot { width: 8px; height: 8px; border-radius: 50%; background: #67c23a; box-shadow: 0 0 8px #67c23a; animation: pulse 1.5s infinite; flex-shrink: 0; }
@keyframes pulse { 50% { opacity: 0.3; } }
.metric-row { padding: 0 20px; margin-bottom: 8px; }
.metric-box { display: flex; align-items: center; gap: 14px; background: rgba(16,36,74,0.7);
  border: 1px solid rgba(64,158,255,0.25); border-radius: 8px; padding: 16px; min-width: 0; }
.metric-icon { width: 52px; height: 52px; border-radius: 10px; display: flex; align-items: center;
  justify-content: center; color: #fff; flex-shrink: 0; }
.metric-value { font-size: 24px; font-weight: 700; color: #e8f0ff; line-height: 1.1; }
.metric-label { font-size: 12px; color: #7a90b8; margin-top: 6px; }
.chart-row { padding: 8px 20px; }
/* 综合态势四卡片：等宽等高（拉伸至行内最高卡片，图表/内容区填满剩余空间） */
.situation-row :deep(.el-col) { display: flex; }
.situation-row .dash-panel { flex: 1; width: 100%; display: flex; flex-direction: column; }
.situation-row .chart-situation { flex: 1; min-height: 190px; height: auto; }
.situation-row .compliance-list { flex: 1; display: flex; flex-direction: column; justify-content: space-between; }
.chart { width: 100%; }
.chart-trend, .chart-pie { height: 260px; }
.chart-situation { height: 190px; min-width: 0; }
.situation-kpis { display: flex; flex-wrap: wrap; gap: 6px; padding: 2px 0 6px; }
.situation-kpis > div { flex: 1 1 30%; min-width: 0; background: rgba(26,86,219,0.12);
  border: 1px solid rgba(64,158,255,0.14); border-radius: 5px; padding: 6px 8px; }
.situation-kpis span { display: block; font-size: 11px; color: #7a90b8; }
.situation-kpis b { display: block; font-size: 17px; color: #69b1ff; margin-top: 2px; overflow: hidden; text-overflow: ellipsis; }
.situation-kpis small { font-size: 11px; margin-left: 2px; color: #8fa8d4; }
.compliance-list { padding: 4px 2px; }
.compliance-item { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; }
.compliance-item > span { font-size: 11px; color: #8fa8d4; width: 76px; flex-shrink: 0; }
.compliance-item .el-progress { flex: 1; min-width: 40px; }
.compliance-item small { font-size: 11px; color: #c8d6f5; width: 30px; text-align: right; }
.compliance-empty { font-size: 12px; color: #5a72a0; padding: 12px 0; }
.report-foot { font-size: 11px; color: #7a90b8; border-top: 1px solid rgba(122,176,255,0.12); padding-top: 8px; }
.report-foot b { color: #69b1ff; }
.chart-bar { height: 280px; }
.alert-scroll { height: 268px; overflow: hidden; }
.alert-item { display: flex; align-items: center; gap: 8px; padding: 8px 4px;
  border-bottom: 1px solid rgba(122,176,255,0.1); font-size: 12px; }
.alert-level { padding: 1px 6px; border-radius: 3px; font-size: 11px; white-space: nowrap; }
.lvl-5 { background: rgba(217,48,38,0.25); color: #ff6b6b; }
.lvl-4 { background: rgba(255,125,0,0.2); color: #ffa940; }
.lvl-3 { background: rgba(245,197,24,0.2); color: #ffd666; }
.lvl-2 { background: rgba(64,158,255,0.2); color: #69b1ff; }
.alert-title { flex: 1; color: #c8d6f5; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.alert-ip { color: #7ab0ff; font-family: monospace; }
.alert-time { color: #5a72a0; }
.alert-slide-enter-active { transition: all 0.5s ease; }
.alert-slide-enter-from { opacity: 0; transform: translateX(-20px); }
.runtime-panel { margin-top: 4px; }
/* 服务器系统资源 */
.sys-panel { margin-top: 4px; }
.sys-threshold { margin-left: auto; font-size: 11px; font-weight: 400; color: #5a72a0; }
.sys-empty { font-size: 12px; color: #5a72a0; padding: 14px 0; text-align: center; }
.sys-card { background: rgba(26,86,219,0.12); border: 1px solid rgba(64,158,255,0.15);
  border-radius: 6px; padding: 12px 14px; }
.sys-card-head { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; }
.sys-icon { width: 32px; height: 32px; border-radius: 8px; display: flex; align-items: center;
  justify-content: center; font-size: 16px; color: #fff; flex: none; }
.sys-icon.cpu { background: linear-gradient(135deg,#1a56db,#409eff); }
.sys-icon.mem { background: linear-gradient(135deg,#009688,#4caf50); }
.sys-icon.disk { background: linear-gradient(135deg,#7b1fa2,#ba68c8); }
.sys-name { font-size: 13px; font-weight: 600; color: #c8d6f5; }
.sys-sub { font-size: 11px; color: #5a72a0; margin-top: 2px; }
.sys-pct { margin-left: auto; font-size: 18px; font-weight: 700; font-family: monospace; }
.sys-pct.ok { color: #4caf50; }
.sys-pct.warn { color: #ffb74d; }
.sys-pct.danger { color: #ef5350; }
.disk-row { display: flex; align-items: center; gap: 8px; margin-top: 4px; }
.disk-mount { width: 118px; font-size: 11px; color: #8fa8d4; font-family: monospace;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: none; }
.disk-bar { flex: 1; min-width: 0; }
.disk-pct { width: 44px; text-align: right; font-size: 11px; font-family: monospace; flex: none; }
.disk-pct.ok { color: #4caf50; }
.disk-pct.warn { color: #ffb74d; }
.disk-pct.danger { color: #ef5350; }
.runtime-item { background: rgba(26,86,219,0.12); border: 1px solid rgba(64,158,255,0.15);
  border-radius: 6px; padding: 12px 14px; margin-top: 10px; }
.rt-label { font-size: 12px; color: #7a90b8; }
.rt-value { font-size: 20px; font-weight: 700; color: #69b1ff; margin: 4px 0; }
.rt-desc { font-size: 11px; color: #5a72a0; }

@media (min-width: 1600px) { .header-side { min-width: 300px; } }
@media (max-width: 1199px) {
  .dash-header { padding: 0 14px; }
  .metric-row, .chart-row { padding-left: 12px; padding-right: 12px; }
}
@media (max-width: 991px) {
  .dash-header { min-height: 56px; padding: 8px 12px; }
  .dash-title { order: -1; width: 100%; text-align: center; }
  .header-side.left, .header-side.right { flex: 1; }
  .header-side.left { justify-content: flex-start; }
  .header-side.right { justify-content: flex-end; }
  .sse-full { display: none; }
  .sse-short { display: inline; }
  .metric-box { gap: 10px; padding: 12px; }
  .metric-icon { width: 44px; height: 44px; }
  .metric-value { font-size: 20px; }
  .metric-label { font-size: 11px; }
  .chart-trend, .chart-pie { height: 220px; }
  .chart-bar { height: 240px; }
}
@media (max-width: 767px) {
  .dash-screen { padding-bottom: 10px; }
  .dash-header { padding: 8px; gap: 8px; }
  .dash-title { font-size: 15px; letter-spacing: 0; }
  .header-side.left, .header-side.right { font-size: 11px; gap: 6px; }
  .metric-row, .chart-row { padding-left: 8px; padding-right: 8px; }
  .metric-box { padding: 10px; }
  .metric-icon { width: 38px; height: 38px; }
  .metric-value { font-size: 18px; }
  .chart-trend, .chart-pie { height: 180px; }
  .chart-bar { height: 200px; }
  .alert-scroll { height: 200px; }
  .runtime-item { padding: 10px; margin-top: 8px; }
  .rt-value { font-size: 17px; }
  .dash-panel-title { font-size: 13px; padding-bottom: 8px; margin-bottom: 6px; }
}
</style>
