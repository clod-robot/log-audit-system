<template>
  <div class="page-container">
    <div class="table-card">
      <div class="toolbar">
        <span style="font-weight:600;font-size:16px">接入协议</span>
        <el-tag type="info" size="small">Syslog UDP/TCP/TLS(RFC5425) / SNMP / ODBC·JDBC / FTP·SFTP 等协议端口与接入方式配置</el-tag>
        <el-button type="primary" icon="EditPen" size="small" :disabled="!selected" @click="openPortEdit()">修改</el-button>
        <el-button icon="Refresh" size="small" @click="reloadAll">重载全部通道</el-button>
        <el-tag v-if="selected" size="small" type="warning">已选中：{{ selectedLabel }}</el-tag>
      </div>

      <div class="guide-card">
        <div class="guide-title">设备侧填写指引（平台地址：{{ host }}）</div>
        <el-table :data="guides" border stripe size="small">
          <el-table-column prop="label" label="协议" width="150" />
          <el-table-column label="方向" width="110" align="center">
            <template #default="{ row }">
              <el-tag :type="row.direction === '设备推送平台' ? 'primary' : 'warning'" size="small" effect="plain">{{ row.direction }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="目标地址 / 填写位置" min-width="230">
            <template #default="{ row }">
              <code>{{ row.target }}</code>
              <el-button v-if="row.copyable" link type="primary" size="small" @click="copy(row.target)">复制</el-button>
              <el-button v-if="row.code === 'SYSLOG_TLS'" link type="success" size="small" @click="downloadTlsCert">下载证书</el-button>
            </template>
          </el-table-column>
          <el-table-column prop="port" label="端口" width="90" align="center" />
          <el-table-column prop="how" label="设备侧具体怎么填" min-width="330" />
        </el-table>
        <div class="guide-note">
          Syslog UDP/TCP/TLS 为设备主动推送且首次上报即自动登记数据源（无需手动新增）：在设备日志外发配置里填平台 IP、端口与协议；SNMP/HTTP 也是设备推送，但需先手动新增数据源；ODBC/JDBC、FTP/SFTP、WMI、Kafka、云日志为平台主动拉取：在下方表单里填设备的地址、端口与账号，设备侧无需推日志。卡片端口可在选中后点「修改」调整，保存后引擎自动重绑监听端口、即时生效；如遇特权端口被占用导致重绑失败会提示需重启后端。Syslog TLS（RFC 5425）走加密通道，设备需先「下载证书」并信任后再以 TLS 方式外发。Syslog 来源白名单由 SYSLOG_ALLOWED_SOURCES 环境变量控制（为空不限制，生产建议配置网段）。
        </div>
      </div>

      <el-row :gutter="12">
        <el-col v-for="p in protocols" :key="p.code" :xs="24" :sm="12" :md="8" :lg="6">
          <div class="proto-card" :class="{ active: selected === p.code, key: KEY_PROTOCOLS.includes(p.code) }"
               @click="chooseProtocol(p.code)">
            <div class="proto-head">
              <el-icon :size="22"><component :is="protoIcon(p.code)" /></el-icon>
              <span class="proto-label">{{ p.label }}</span>
              <el-tag :type="p.available ? 'success' : 'info'" size="small" effect="plain">
                {{ p.available ? '已就绪' : '未就绪' }}
              </el-tag>
            </div>
            <div class="proto-meta">
              <span class="meta-item"><b>当前端口</b> {{ portText(p) }}</span>
              <span class="meta-item"><b>接入方式</b> {{ p.accessMode || (p.active ? '主动采集' : '被动接收') }}</span>
            </div>
            <div class="proto-usage">{{ p.usage }}</div>
            <div class="proto-fill">设备侧填写：{{ fillHint(p.code) }}</div>
            <div class="proto-count">
              已配置 {{ countOf(p.code) }} 条数据源
              <el-tag v-if="isAutoRegistered(p.code)" type="success" size="small" effect="plain" style="margin-left:6px">首次上报自动登记</el-tag>
            </div>
          </div>
        </el-col>
      </el-row>
    </div>

    <div class="table-card">
      <div class="toolbar">
        <el-input v-model="query.keyword" placeholder="数据源名称 / 主机" size="small" clearable
                  style="width:200px" @keyup.enter="doSearch" />
        <el-select v-model="query.protocol" placeholder="全部协议" size="small" clearable style="width:180px" @change="doSearch">
          <el-option v-for="p in protocols" :key="p.code" :label="p.label" :value="p.code" />
        </el-select>
        <el-select v-model="query.enabled" placeholder="全部状态" size="small" clearable style="width:110px" @change="doSearch">
          <el-option label="已启用" :value="1" /><el-option label="已停用" :value="0" />
        </el-select>
        <el-button type="primary" icon="Search" size="small" @click="doSearch">查询</el-button>
        <el-button type="primary" plain icon="Plus" size="small" @click="openAdd()">新增数据源</el-button>
        <el-button size="small" @click="clearFilter">显示全部协议</el-button>
        <el-tag v-if="selected" size="small" type="warning">当前筛选：{{ selectedLabel }}</el-tag>
      </div>

      <el-table :data="list" border stripe size="small" style="width:100%" v-loading="loading">
        <el-table-column prop="sourceName" label="数据源名称" min-width="150" show-overflow-tooltip />
        <el-table-column prop="protocol" label="协议" width="140">
          <template #default="{ row }"><el-tag size="small" effect="plain">{{ protocolLabel(row.protocol) }}</el-tag></template>
        </el-table-column>
        <el-table-column label="主机 / 端口" min-width="170">
          <template #default="{ row }">{{ row.host || '-' }}<span v-if="row.port">:{{ row.port }}</span></template>
        </el-table-column>
        <el-table-column label="状态" width="100" align="center">
          <template #default="{ row }">
            <el-tag :type="row.enabled ? 'success' : 'info'" size="small">{{ row.enabled ? '启用' : '停用' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="健康" width="100" align="center">
          <template #default="{ row }">
            <el-tag :type="row.healthStatus === 1 ? 'success' : (row.healthStatus === 2 ? 'danger' : 'info')" size="small">
              {{ row.healthStatus === 1 ? '正常' : (row.healthStatus === 2 ? '异常' : '未检测') }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="collectedCount" label="已采集" width="100" align="center" />
        <el-table-column prop="lastError" label="最近错误" min-width="160" show-overflow-tooltip />
        <el-table-column label="操作" width="220" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="edit(row)">编辑</el-button>
            <el-button link :type="row.enabled ? 'warning' : 'success'" size="small" @click="toggle(row)">
              {{ row.enabled ? '停用' : '启动' }}
            </el-button>
            <el-button v-if="row.protocol === 'HTTP'" link type="warning" size="small" @click="rotateToken(row)">令牌</el-button>
            <el-button link type="danger" size="small" @click="remove(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>

      <el-pagination v-model:current-page="page" v-model:page-size="size" :total="total"
                     :page-sizes="[10,20,50]" layout="total, sizes, prev, pager, next"
                     style="margin-top:12px;justify-content:flex-end"
                     @current-change="load" @size-change="() => { page = 1; load() }" />
    </div>

    <el-dialog v-model="portDialog" title="修改协议端口" width="460px">
      <el-alert type="info" :closable="false" show-icon style="margin-bottom:14px"
                title="保存后引擎立即重绑监听端口、即时生效，并同步更新设备侧填写指引；若端口被占用或无权限绑定，将自动回滚旧端口并提示需重启后端。" />
      <el-form :model="portForm" label-width="100px" size="small">
        <el-form-item label="接入协议">
          <el-input :model-value="selectedProto ? selectedProto.label : selected" readonly />
        </el-form-item>
        <el-form-item label="接入方式">
          <el-input :model-value="selectedProto ? (selectedProto.accessMode || (selectedProto.active ? '主动采集' : '被动接收')) : ''" readonly />
        </el-form-item>
        <el-form-item label="端口">
          <el-input-number v-model="portForm.port" :min="1" :max="65535" controls-position="right" style="width:180px" />
          <span class="form-tip" style="margin-left:10px">默认 {{ selectedProto?.defaultPort || '-' }}</span>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button size="small" @click="portDialog = false">取消</el-button>
        <el-button type="primary" size="small" :loading="portSaving" @click="savePort">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="dialog" :title="isEdit ? '编辑数据源' : '手动新增数据源'" width="640px">
      <el-alert type="info" :closable="false" show-icon style="margin-bottom:14px"
                :title="activeProto ? activeProto.label + '：' + activeProto.usage : '选择协议后按提示填写连接参数'" />
      <el-form ref="formRef" :model="form" :rules="rules" label-width="100px" size="small">
        <el-form-item label="数据源名称" prop="sourceName">
          <el-input v-model="form.sourceName" placeholder="例如 核心交换机-Syslog" />
        </el-form-item>
        <el-form-item label="采集协议" prop="protocol">
          <el-select v-model="form.protocol" style="width:100%" @change="onProtocolChange">
            <el-option v-for="p in manualProtocols" :key="p.code" :label="p.label + (p.available ? '' : '（未就绪）')" :value="p.code" />
          </el-select>
          <div class="form-tip">Syslog UDP/TCP/TLS 由设备首次上报自动登记，无需手动新增</div>
        </el-form-item>
        <el-form-item label="主机地址">
          <el-input v-model="form.host" :placeholder="['SYSLOG_UDP','SYSLOG_TCP','SNMP_TRAP','FTP','SFTP','JDBC','WMI','KAFKA'].includes(form.protocol) ? '对端主机 IP / 域名' : '被动接收协议可留空'" />
        </el-form-item>
        <el-form-item label="端口">
          <el-input-number v-model="form.port" :min="0" :max="65535" controls-position="right" style="width:160px" />
        </el-form-item>
        <el-form-item label="配置参数(JSON)">
          <el-input v-model="form.configJson" type="textarea" :rows="5" :placeholder="configPlaceholder" />
          <div class="form-tip">填写协议特有参数；HTTP 推送保存后点列表里的「令牌」生成 X-Ingest-Token</div>
        </el-form-item>
        <el-form-item label="资产分类">
          <el-select v-model="form.assetCategory" style="width:100%">
            <el-option v-for="c in ['网络设备','安全设备','主机服务器','数据库','中间件','应用系统','云平台','其他']" :key="c" :label="c" :value="c" />
          </el-select>
        </el-form-item>
        <el-form-item label="备注">
          <el-input v-model="form.remark" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button size="small" @click="dialog = false">取消</el-button>
        <el-button type="primary" size="small" @click="save">保存并启用</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="tokenDialog" title="HTTP 接入令牌" width="520px">
      <p style="font-size:13px;color:#606266">保存后复制令牌，推送日志时放入请求头 <code>X-Ingest-Token</code>：{{ tokenDatasource }}</p>
      <el-input v-model="tokenValue" readonly />
      <template #footer><el-button type="primary" size="small" @click="tokenDialog = false">完成</el-button></template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { collectorApi } from '@/api'

const KEY_PROTOCOLS = ['SYSLOG_UDP', 'SYSLOG_TCP', 'SYSLOG_TLS', 'SNMP_TRAP', 'HTTP']
const host = window.location.hostname || '192.168.100.3'
const httpPort = window.location.port || '8090'
const httpUrl = `http://${host}:${httpPort}/api/ingest/http`

const protocols = ref([])
const portOf = (code, fallback) => protocols.value.find(p => p.code === code)?.port ?? fallback
const guides = computed(() => [
  { label: 'Syslog UDP', direction: '设备推送平台', target: host, port: `UDP ${portOf('SYSLOG_UDP', 5140)}`, how: `设备日志外发目的地址填平台 IP，协议 UDP，端口 ${portOf('SYSLOG_UDP', 5140)}（如交换机/防火墙的 syslog server 配置）`, copyable: true },
  { label: 'Syslog TCP', direction: '设备推送平台', target: host, port: `TCP ${portOf('SYSLOG_TCP', 5141)}`, how: `设备日志外发目的地址填平台 IP，协议 TCP，端口 ${portOf('SYSLOG_TCP', 5141)}（RFC6587 非透传帧）`, copyable: true },
  { label: 'Syslog TLS', direction: '设备推送平台', target: host, port: `TCP ${portOf('SYSLOG_TLS', 601)}`, code: 'SYSLOG_TLS', how: `设备日志外发选 TLS/TCP 协议，目的填平台 IP、端口 ${portOf('SYSLOG_TLS', 601)}；先点「下载证书」导入并信任平台证书（自签），消息按 RFC5425 octet-counting 帧（<长度> <日志>）发送；生产建议替换为 CA 签发证书`, copyable: true },
  { label: 'SNMP Trap', direction: '设备推送平台', target: host, port: `UDP ${portOf('SNMP_TRAP', 1162)}`, how: `设备 Trap 目的地址填平台 IP、端口 ${portOf('SNMP_TRAP', 1162)}；需先在下方新增一条 SNMP_TRAP 数据源并填写 community 才会启动监听`, copyable: true },
  { label: 'HTTP 推送', direction: '设备推送平台', target: httpUrl, port: httpPort, how: '业务系统 POST JSON 到该地址，请求头 X-Ingest-Token 填下方列表「令牌」生成的明文；保存数据源后令牌即时生效', copyable: true },
  { label: 'ODBC/JDBC', direction: '平台拉取设备', target: '设备数据库地址', port: `TCP ${portOf('JDBC', 3306)}`, how: '在下方新增 JDBC 数据源时填数据库主机、端口（如 MySQL 3306）与查询 SQL、水位列，平台定时增量拉取；设备只需开放读账号', copyable: false },
  { label: 'FTP / SFTP', direction: '平台拉取设备', target: '设备 FTP/SFTP 地址', port: `${portOf('FTP', 21)} / ${portOf('SFTP', 22)}`, how: '在下方新增 FTP 或 SFTP 数据源时填设备地址、端口、账号密码与日志目录/文件名正则，平台定时拉取', copyable: false },
  { label: 'WMI', direction: '平台拉取设备', target: 'Windows 主机地址', port: '135 / 5985', how: '在下方新增 WMI 数据源填 Windows 主机与账号，平台采集事件日志', copyable: false },
  { label: 'Kafka', direction: '平台订阅', target: 'Kafka bootstrap', port: `${portOf('KAFKA', 9092)}`, how: '在下方新增 KAFKA 数据源填 bootstrapServers、topic、groupId，平台订阅消费', copyable: false },
  { label: 'Agent', direction: 'Agent 上报', target: httpUrl, port: httpPort, how: '内网 Agent 安装后指向该接入地址并使用数据源令牌上报', copyable: true },
  { label: '云日志', direction: '平台拉取设备', target: '云平台日志服务', port: 'HTTPS 443', how: '在下方新增 CLOUD_LOG 数据源并绑定云账号，平台调用云厂商日志 API 拉取；设备侧无需配置', copyable: false }
])
const PORT_PREFIX = {
  SYSLOG_UDP: 'UDP', SYSLOG_TCP: 'TCP', SYSLOG_TLS: 'TLS', SNMP_TRAP: 'UDP', HTTP: 'HTTP',
  JDBC: 'TCP', FTP: 'TCP', SFTP: 'TCP', WMI: 'TCP', KAFKA: 'TCP',
  AGENT: 'HTTP', CLOUD_LOG: 'HTTPS'
}
const portText = p => `${PORT_PREFIX[p.code] || ''} ${p.port}`.trim()
const fillHint = code => {
  const g = guides.value.find(x => x.label.startsWith(code.replace('_', ' ')) ||
    (code === 'SYSLOG_UDP' && x.label === 'Syslog UDP') ||
    (code === 'SYSLOG_TCP' && x.label === 'Syslog TCP') ||
    (code === 'SYSLOG_TLS' && x.label === 'Syslog TLS') ||
    (code === 'JDBC' && x.label === 'ODBC/JDBC') ||
    (code === 'FTP' && x.label.startsWith('FTP')) ||
    (code === 'SFTP' && x.label.startsWith('SFTP')) ||
    (code === 'HTTP' && x.label === 'HTTP 推送') ||
    (code === 'SNMP_TRAP' && x.label === 'SNMP Trap') ||
    (code === 'WMI' && x.label === 'WMI') ||
    (code === 'KAFKA' && x.label === 'Kafka') ||
    (code === 'AGENT' && x.label === 'Agent') ||
    (code === 'CLOUD_LOG' && x.label === '云日志'))
  return g ? (g.direction === '设备推送平台' || g.direction === 'Agent 上报' ? `${g.target} (${g.port})` : '在下方表单填设备地址与端口') : '见下方接入指引'
}
function copy(text) {
  if (navigator.clipboard?.writeText) navigator.clipboard.writeText(text).then(() => ElMessage.success('已复制')).catch(() => {})
  else ElMessage.info('请手动复制：' + text)
}
async function downloadTlsCert() {
  try {
    const res = await collectorApi.datasources.tlsCert()
    const blob = res instanceof Blob ? res : new Blob([res])
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'syslog-tls-cert.pem'
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
    ElMessage.success('证书已下载，请在设备侧导入并信任')
  } catch (e) {
    ElMessage.error('证书下载失败：' + (e?.message || '请稍后重试'))
  }
}
const selected = ref('')
const list = ref([])
const total = ref(0)
const page = ref(1)
const size = ref(20)
const loading = ref(false)
const query = reactive({ keyword: '', protocol: '', enabled: '' })

const dialog = ref(false)
const isEdit = ref(false)
const formRef = ref()
const form = reactive({ id: null, sourceName: '', protocol: 'SYSLOG_UDP', host: '', port: 514,
  configJson: '', assetCategory: '网络设备', remark: '', enabled: 1 })
const rules = {
  sourceName: [{ required: true, message: '请输入数据源名称', trigger: 'blur' }],
  protocol: [{ required: true, message: '请选择采集协议', trigger: 'change' }]
}
const tokenDialog = ref(false)
const tokenValue = ref('')
const tokenDatasource = ref('')

const portDialog = ref(false)
const portSaving = ref(false)
const portForm = reactive({ port: 514 })

// Syslog 由首次上报自动登记数据源，不再提供手动新增
const AUTO_REGISTERED = ['SYSLOG_UDP', 'SYSLOG_TCP', 'SYSLOG_TLS']
const manualProtocols = computed(() => protocols.value.filter(p => !AUTO_REGISTERED.includes(p.code)))
const isAutoRegistered = code => AUTO_REGISTERED.includes(code)

const selectedProto = computed(() => protocols.value.find(p => p.code === selected.value))
const selectedLabel = computed(() => selectedProto.value?.label || selected.value)
const activeProto = computed(() => protocols.value.find(p => p.code === form.protocol))
const protocolLabel = code => protocols.value.find(p => p.code === code)?.label || code
const protoIcon = code => ({
  SYSLOG_UDP: 'Connection', SYSLOG_TCP: 'Link', SYSLOG_TLS: 'Lock', SNMP_TRAP: 'Bell', HTTP: 'Promotion',
  JDBC: 'Coin', WMI: 'Monitor', FTP: 'FolderOpened', SFTP: 'FolderOpened',
  KAFKA: 'Share', AGENT: 'Cpu', CLOUD_LOG: 'Cloudy'
}[code] || 'Connection')

const configPlaceholder = computed(() => {
  switch (form.protocol) {
    case 'SYSLOG_UDP': case 'SYSLOG_TCP': case 'SYSLOG_TLS': return '{"charset":"UTF-8","maxLength":8192,"tls":"平台级监听，设备侧需信任证书"}'
    case 'SNMP_TRAP': return `{"port":${portOf('SNMP_TRAP', 1162)},"community":"public"}`
    case 'JDBC': return '{"url":"jdbc:mysql://10.0.0.8:3306/audit","driver":"com.mysql.cj.jdbc.Driver","user":"reader","password":"***","query":"SELECT * FROM t_log","watermarkColumn":"id","intervalSec":30}'
    case 'FTP': case 'SFTP': return '{"host":"10.0.0.9","port":21,"user":"audit","password":"***","remoteDir":"/var/log/app","filePattern":".*\\\\.log$","encoding":"UTF-8","intervalSec":60}'
    case 'WMI': return '{"className":"Win32_NTLogEvent","filter":"Logfile=\'Security\'","sinceMinutes":5,"intervalSec":30}'
    case 'KAFKA': return '{"bootstrapServers":"10.0.0.9:9092","topic":"app-logs","groupId":"audit-collect","intervalSec":10}'
    case 'HTTP': return '{"tokenHint":"保存后点击列表中的“令牌”生成 X-Ingest-Token"}'
    default: return '协议参数（JSON），可留空使用默认值'
  }
})

const countMap = ref({})
const countOf = code => countMap.value[code] || 0

async function loadProtocols() {
  try {
    const res = await collectorApi.datasources.protocols()
    protocols.value = res?.data || []
  } catch (e) { /* ignore */ }
}

async function load() {
  loading.value = true
  try {
    const params = { page: page.value, size: size.value }
    if (query.keyword) params.keyword = query.keyword
    if (query.protocol) params.protocol = query.protocol
    if (query.enabled !== '' && query.enabled !== null) params.enabled = query.enabled
    const res = await collectorApi.datasources.page(params)
    const data = res?.data || {}
    list.value = data.list || []
    total.value = Number(data.total || 0)
    const m = {}
    list.value.forEach(r => { m[r.protocol] = (m[r.protocol] || 0) + 1 })
    countMap.value = m
  } catch (e) { list.value = []; total.value = 0 }
  loading.value = false
}

function doSearch() { page.value = 1; load() }
function clearFilter() { selected.value = ''; query.protocol = ''; query.keyword = ''; query.enabled = ''; doSearch() }
function chooseProtocol(code) {
  selected.value = selected.value === code ? '' : code
  query.protocol = selected.value
  doSearch()
}

function openPortEdit() {
  if (!selected.value || !selectedProto.value) return
  portForm.port = selectedProto.value.port
  portDialog.value = true
}
async function savePort() {
  if (!selected.value) return
  portSaving.value = true
  try {
    const res = await collectorApi.datasources.updateProtocolPort(selected.value, portForm.port)
    portDialog.value = false
    const applied = res?.data?.applied !== false
    if (applied) {
      ElMessage.success('端口已保存并即时生效，引擎已监听新端口')
    } else {
      ElMessage.warning('端口已保存，但监听端口重绑失败（可能被占用/无权限），已回滚旧端口，需重启后端服务生效')
    }
    await loadProtocols()
  } catch (e) { /* 拦截器已提示 */ }
  portSaving.value = false
}

function onProtocolChange() {
  const p = protocols.value.find(x => x.code === form.protocol)
  form.port = p ? p.port : null
}
function openAdd() {
  isEdit.value = false
  // Syslog 由首次上报自动登记，手动新增时回退到可手动配置的协议
  let code = selected.value
  if (!code || isAutoRegistered(code)) code = 'SNMP_TRAP'
  const p = protocols.value.find(x => x.code === code)
  Object.assign(form, { id: null, sourceName: '', protocol: code,
    host: '', port: p ? p.port : null,
    configJson: '', assetCategory: '网络设备', remark: '', enabled: 1 })
  dialog.value = true
}
function edit(row) {
  isEdit.value = true
  Object.assign(form, { id: row.id, sourceName: row.sourceName, protocol: row.protocol,
    host: row.host || '', port: row.port, configJson: row.configJson || '',
    assetCategory: row.assetCategory || '网络设备', remark: row.remark || '', enabled: row.enabled ?? 1 })
  dialog.value = true
}
function save() {
  formRef.value.validate(async valid => {
    if (!valid) return
    try {
      await collectorApi.datasources.save({ ...form })
      dialog.value = false
      ElMessage.success('保存成功，采集通道已同步')
      load()
    } catch (e) { /* 拦截器已提示 */ }
  })
}
async function toggle(row) {
  try {
    if (row.enabled) await collectorApi.datasources.stop(row.id)
    else await collectorApi.datasources.start(row.id)
    ElMessage.success('操作成功')
    load()
  } catch (e) { load() }
}
async function reloadAll() {
  try {
    const res = await collectorApi.datasources.reload()
    ElMessage.success(`已重新加载 ${res?.data?.started ?? 0} 个采集通道`)
    load()
  } catch (e) { /* ignore */ }
}
function remove(row) {
  ElMessageBox.confirm(`确认删除数据源「${row.sourceName}」？`, '提示', { type: 'warning' })
    .then(async () => { await collectorApi.datasources.remove(row.id); ElMessage.success('删除成功'); load() })
    .catch(() => {})
}
async function rotateToken(row) {
  try {
    await ElMessageBox.confirm('重新生成后旧令牌立即失效，确认继续？', '生成接入令牌', { type: 'warning' })
    const res = await collectorApi.datasources.token(row.id)
    tokenValue.value = res?.data?.token || ''
    tokenDatasource.value = row.sourceName
    tokenDialog.value = true
  } catch (e) { /* ignore */ }
}

onMounted(() => { loadProtocols(); load() })
</script>

<style scoped>
.page-container { padding: 16px; }
.table-card { background: #fff; border-radius: 8px; padding: 16px; margin-bottom: 16px; box-shadow: 0 1px 4px rgba(0,0,0,.06); }
.toolbar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 14px; }
.proto-card { background: #f8fafc; border: 1px solid #e4e7ed; border-radius: 8px; padding: 12px; margin-bottom: 12px; cursor: pointer; transition: .15s; }
.proto-card:hover { border-color: #409eff; transform: translateY(-1px); }
.proto-card.active { border-color: #409eff; background: #ecf5ff; box-shadow: 0 0 0 2px rgba(64,158,255,.15); }
.proto-card.key { border-left: 3px solid #409eff; }
.proto-head { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; color: #1f2d3d; }
.proto-label { font-weight: 600; flex: 1; font-size: 14px; }
.proto-meta { display: flex; gap: 14px; flex-wrap: wrap; margin-bottom: 6px; }
.meta-item { font-size: 12px; color: #409eff; background: #f0f7ff; border-radius: 4px; padding: 2px 7px; }
.meta-item b { color: #909399; font-weight: 400; margin-right: 3px; }
.proto-usage { font-size: 12px; color: #606266; line-height: 1.5; min-height: 36px; }
.proto-fill { font-size: 12px; color: #e6a23c; line-height: 1.5; margin-top: 4px; word-break: break-all; }
.proto-count { font-size: 12px; color: #909399; margin-top: 6px; }
.guide-card { background: #f8fafc; border: 1px solid #e4e7ed; border-radius: 8px; padding: 12px; margin-bottom: 14px; }
.guide-title { font-weight: 600; margin-bottom: 10px; }
.guide-note { font-size: 12px; color: #909399; margin-top: 8px; line-height: 1.7; }
.form-tip { font-size: 12px; color: #909399; margin-top: 4px; }
code { background: #eef2ff; padding: 2px 6px; border-radius: 4px; }
</style>
