<template>
  <div class="page-container">
    <el-tabs v-model="activeTab" class="settings-tabs">
      <!-- ============ 基础配置 ============ -->
      <el-tab-pane label="基础配置" name="general">
        <div class="settings-card">
          <el-form label-width="190px" class="settings-form">
            <el-form-item v-for="it in groupItems('general')" :key="it.key" :label="it.label">
              <div class="item-control">
                <el-switch v-if="it.type === 'bool'" v-model="form[it.key]" />
                <el-input-number v-else-if="it.type === 'number'" v-model="form[it.key]"
                  :min="1" controls-position="right" style="width: 200px" />
                <el-input v-else v-model="form[it.key]" style="max-width: 480px" />
                <el-tag v-if="it.restartRequired" size="small" type="info" class="item-tag">重启生效</el-tag>
                <el-tag v-else size="small" type="success" class="item-tag">即时生效</el-tag>
                <el-tag v-if="it.modified" size="small" type="warning" class="item-tag">已自定义</el-tag>
              </div>
              <div class="item-desc">{{ it.description }}</div>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :loading="saving" @click="saveGroup('general')">保存基础配置</el-button>
              <el-button @click="reload">还原读取</el-button>
            </el-form-item>
          </el-form>
        </div>
      </el-tab-pane>

      <!-- ============ 网络与接入 ============ -->
      <el-tab-pane label="网络与接入" name="network">
        <div class="settings-card">
          <el-form label-width="190px" class="settings-form">
            <el-form-item v-for="it in groupItems('network')" :key="it.key" :label="it.label">
              <div class="item-control">
                <el-input v-model="form[it.key]" style="max-width: 480px"
                  :placeholder="it.type === 'text' ? '' : '端口'" />
                <el-tag size="small" type="info" class="item-tag">重启生效</el-tag>
                <el-tag v-if="it.modified" size="small" type="warning" class="item-tag">已自定义</el-tag>
              </div>
              <div class="item-desc">{{ it.description }}</div>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :loading="saving" @click="saveGroup('network')">保存网络配置</el-button>
              <el-button @click="reload">还原读取</el-button>
            </el-form-item>
          </el-form>
          <el-alert type="success" :closable="false" show-icon
            title="Syslog 端口 / 绑定地址 / 可信源白名单保存后引擎自动重绑监听通道、立即生效；仅 CORS 与可信反向代理需重启后端服务生效。" />
        </div>
      </el-tab-pane>

      <!-- ============ 网络管理（网卡 / 诊断 / NTP） ============ -->
      <el-tab-pane label="网络管理" name="netmgmt">
        <div class="settings-card">
          <div class="netmgmt-status-bar">
            <div class="netmgmt-status-left">
              <span class="netmgmt-label">当前访问 IP</span>
              <el-tag effect="dark" size="large" class="netmgmt-ip">{{ myIp || '读取中...' }}</el-tag>
              <el-button size="small" :loading="nicLoading" @click="loadInterfaces">
                刷新网卡
              </el-button>
            </div>
          </div>

          <!-- 网卡列表 -->
          <el-table :data="nicRows" size="small" border class="nic-table" v-loading="nicLoading">
            <el-table-column prop="ifname" label="网口" width="140" />
            <el-table-column label="IPv4 地址" min-width="180">
              <template #default="{ row }">
                <el-tag v-for="a in row.ipv4" :key="a" size="small" class="ntp-tag">{{ a }}</el-tag>
                <span v-if="!row.ipv4.length" class="ip-empty">未配置</span>
              </template>
            </el-table-column>
            <el-table-column label="IPv6" min-width="160" show-overflow-tooltip>
              <template #default="{ row }">{{ row.ipv6.join('  ') || '-' }}</template>
            </el-table-column>
            <el-table-column prop="mac" label="MAC" width="180">
              <template #default="{ row }">{{ row.mac || '-' }}</template>
            </el-table-column>
            <el-table-column label="状态" width="90">
              <template #default="{ row }">
                <el-tag :type="row.up ? 'success' : 'info'" size="small">{{ row.up ? 'UP' : 'DOWN' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="操作" width="110" fixed="right">
              <template #default="{ row }">
                <el-button size="small" type="primary" plain :disabled="row.ifname === 'lo'"
                  @click="openNicDialog(row)">设置 IP</el-button>
              </template>
            </el-table-column>
          </el-table>

          <div class="route-box">
            <div class="route-title">默认网关 / 路由</div>
            <div v-for="r in routeLines" :key="r" class="step-line">{{ r }}</div>
            <div v-if="!routeLines.length" class="ip-empty">暂无路由信息</div>
          </div>

          <!-- 诊断工具 -->
          <div class="diag-box">
            <div class="route-title">连通性诊断</div>
            <div class="diag-controls">
              <el-input v-model="diagTarget" placeholder="目标 IP 或域名，如 192.168.100.1 或 www.baidu.com"
                style="max-width: 360px" @keyup.enter="runDiag('ping')">
                <template #append><el-button :loading="diagLoading === 'ping'" @click="runDiag('ping')">Ping</el-button></template>
              </el-input>
              <el-button type="primary" plain :loading="diagLoading === 'traceroute'" @click="runDiag('traceroute')">
                路由追踪
              </el-button>
            </div>
            <el-input v-if="diagOutput" v-model="diagOutput" type="textarea" :rows="10" readonly class="diag-output" />
          </div>

          <!-- NTP 服务器 -->
          <div class="diag-box">
            <div class="route-title">NTP 时间服务器</div>
            <el-form label-width="190px" class="settings-form">
              <el-form-item label="NTP 服务器">
                <el-input v-model="ntp.servers" placeholder="多个服务器用空格分隔，如：ntp.aliyun.com ntp1.aliyun.com"
                  style="max-width: 480px" />
              </el-form-item>
              <el-form-item label="备用服务器 (Fallback)">
                <el-input v-model="ntp.fallback" placeholder="主服务器不可达时使用" style="max-width: 480px" />
              </el-form-item>
              <el-form-item>
                <el-button type="primary" :loading="applyingNtp" @click="applyNtpFromNetmgmt">应用到操作系统</el-button>
                <span class="apply-hint">写入 /etc/systemd/timesyncd.conf 并重启 systemd-timesyncd</span>
              </el-form-item>
            </el-form>
          </div>

          <el-alert type="warning" :closable="false" show-icon class="netmgmt-alert"
            title="修改网口 IP 会直接写入实体机（netplan 持久化，重启不丢）并立即生效。若改错当前管理网口的 IP 或网关，可能导致无法通过原地址访问本系统，请谨慎操作；配置失败时系统会自动回退到备份。" />
        </div>
      </el-tab-pane>

      <!-- 网口 IP 设置对话框 -->
      <el-dialog v-model="nicDialog.visible" :title="`设置网口 IP - ${nicDialog.ifname}`" width="520px">
        <el-form label-width="110px">
          <el-form-item label="网口">{{ nicDialog.ifname }}</el-form-item>
          <el-form-item label="IP 地址" required>
            <el-input v-model="nicDialog.ip" placeholder="如 192.168.100.3" />
          </el-form-item>
          <el-form-item label="子网前缀" required>
            <el-input-number v-model="nicDialog.prefix" :min="1" :max="32" controls-position="right" style="width: 160px" />
            <span class="apply-hint">/24 对应 255.255.255.0</span>
          </el-form-item>
          <el-form-item label="默认网关">
            <el-input v-model="nicDialog.gateway" placeholder="可留空，如 192.168.100.1" />
          </el-form-item>
        </el-form>
        <el-alert type="warning" :closable="false" show-icon
          title="确认后立即写入实体机并生效。若修改的是当前访问路径经过的网口，请确保新地址/网关可达，否则会失去连接。" />
        <template #footer>
          <el-button @click="nicDialog.visible = false">取消</el-button>
          <el-button type="primary" :loading="nicDialog.saving" @click="saveNic">确认写入实体机</el-button>
        </template>
      </el-dialog>

      <el-tab-pane label="时间同步(NTP)" name="ntp">
        <div class="settings-card">
          <div class="ntp-status-bar">
            <template v-if="ntp.status?.available">
              <el-tag :type="ntp.status.synchronized ? 'success' : 'warning'" effect="dark" size="large">
                {{ ntp.status.synchronized ? '✓ 系统时钟已与 NTP 同步' : '时钟未同步' }}
              </el-tag>
              <el-tag :type="ntp.status.ntpEnabled ? 'success' : 'danger'">
                NTP {{ ntp.status.ntpEnabled ? '已启用' : '未启用' }}
              </el-tag>
              <span class="ntp-tz">时区：{{ ntp.status.timezone }}</span>
            </template>
            <template v-else>
              <el-tag type="info" size="large">无法读取时间服务状态（{{ ntp.status?.reason || '未知' }}）</el-tag>
            </template>
            <el-button size="small" :loading="refreshingStatus" @click="refreshNtpStatus">刷新状态</el-button>
          </div>

          <el-form label-width="190px" class="settings-form">
            <el-form-item label="NTP 服务器">
              <el-input v-model="ntp.servers" placeholder="多个服务器用空格分隔，如：ntp.aliyun.com ntp1.aliyun.com"
                style="max-width: 480px" />
              <div class="ntp-tags">
                <el-tag v-for="s in serverList(ntp.servers)" :key="s" size="small" class="ntp-tag">{{ s }}</el-tag>
              </div>
            </el-form-item>
            <el-form-item label="备用服务器 (Fallback)">
              <el-input v-model="ntp.fallback" placeholder="主服务器不可达时使用" style="max-width: 480px" />
              <div class="ntp-tags">
                <el-tag v-for="s in serverList(ntp.fallback)" :key="'f-' + s" size="small" type="info" class="ntp-tag">{{ s }}</el-tag>
              </div>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :loading="applyingNtp" @click="applyNtp">应用到操作系统</el-button>
              <span class="apply-hint">写入 /etc/systemd/timesyncd.conf 并重启 systemd-timesyncd</span>
            </el-form-item>
          </el-form>

          <el-alert v-if="ntpResult" :type="ntpResult.applied ? 'success' : 'error'" :closable="false" show-icon
            :title="ntpResult.applied ? 'NTP 配置已应用到操作系统' : 'NTP 应用未全部成功，请按以下步骤手动处理'" class="ntp-result">
            <div v-for="(s, i) in ntpResult.steps" :key="i" class="step-line">{{ s }}</div>
          </el-alert>
        </div>
      </el-tab-pane>

      <!-- ============ 系统信息 ============ -->
      <el-tab-pane label="系统信息" name="system">
        <div class="settings-card">
          <el-descriptions :column="2" border>
            <el-descriptions-item label="Java 版本">{{ system.javaVersion || '-' }}</el-descriptions-item>
            <el-descriptions-item label="操作系统">{{ system.osName || '-' }} ({{ system.osArch }})</el-descriptions-item>
            <el-descriptions-item label="系统时区">{{ system.timezone || '-' }}</el-descriptions-item>
            <el-descriptions-item label="服务器当前时间">{{ system.now || '-' }}</el-descriptions-item>
            <el-descriptions-item label="JVM 已用内存">{{ system.jvmUsedMemoryMb }} MB</el-descriptions-item>
            <el-descriptions-item label="JVM 最大内存">{{ system.jvmMaxMemoryMb }} MB</el-descriptions-item>
          </el-descriptions>
          <el-alert type="info" :closable="false" show-icon class="mt16"
            title="设置说明：带「重启生效」标记的配置（CORS、可信反向代理）保存后需重启后端服务生效；其余配置（端口、白名单、留存天数、去重窗口等）保存后立即生效。所有配置修改记录均持久化，可追溯修改人与时间。" />
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { settingsApi, networkApi } from '@/api'

const activeTab = ref('general')
const items = ref([])
const system = ref({})
const ntp = reactive({ servers: '', fallback: '', status: {} })
const form = reactive({})
const saving = ref(false)
const applyingNtp = ref(false)
const refreshingStatus = ref(false)
const ntpResult = ref(null)
const myIp = ref('')

// ================= 网络管理（网卡 / 诊断 / NTP） =================
const nicLoading = ref(false)
const nics = ref([])
const routes = ref([])
const nicDialog = reactive({ visible: false, ifname: '', ip: '', prefix: 24, gateway: '', saving: false })
const diagTarget = ref('')
const diagLoading = ref('')
const diagOutput = ref('')

/** 网卡列表行：展开每个网口的 IPv4/IPv6 地址（过滤 veth 虚拟对，避免表格被容器口刷屏） */
const nicRows = computed(() => nics.value
  .filter(n => !String(n.ifname || '').startsWith('veth'))
  .map(n => ({
    ifname: n.ifname,
    mac: n.address || n.mac || '',
    up: n.operstate === 'UP' || n.flags?.includes?.('UP'),
    ipv4: (n.addr_info || []).filter(a => a.family === 'inet').map(a => `${a.local}/${a.prefixlen}`),
    ipv6: (n.addr_info || []).filter(a => a.family === 'inet6' && !a.local?.startsWith('fe80')).map(a => `${a.local}/${a.prefixlen}`)
  })))

/** 路由表关键行：默认路由 + 直连网段 */
const routeLines = computed(() => routes.value
  .filter(r => r.dst === 'default' || !r.dst?.includes('/'))
  .map(r => r.dst === 'default'
    ? `default via ${r.gateway} dev ${r.dev}${r.metric ? ' metric ' + r.metric : ''}`
    : `${r.dst} dev ${r.dev} proto ${r.protocol || 'kernel'}`))

async function loadInterfaces() {
  nicLoading.value = true
  try {
    const res = await networkApi.interfaces()
    if (res?.code === 200) {
      nics.value = res.data?.interfaces || []
      routes.value = res.data?.routes || []
    }
  } finally {
    nicLoading.value = false
  }
}

function openNicDialog(row) {
  nicDialog.ifname = row.ifname
  // 预填当前地址，方便微调
  const cur = row.ipv4[0] || ''
  const [ip, prefix] = cur.split('/')
  nicDialog.ip = ip || ''
  nicDialog.prefix = Number(prefix) || 24
  const gw = routeLines.value.find(l => l.includes('dev ' + row.ifname) && l.startsWith('default'))
  nicDialog.gateway = gw ? (gw.match(/via (\S+)/)?.[1] || '') : ''
  nicDialog.visible = true
}

async function saveNic() {
  if (!/^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(nicDialog.ip)) {
    ElMessage.error('IP 地址格式不正确')
    return
  }
  nicDialog.saving = true
  try {
    const res = await networkApi.applyInterface({
      ifname: nicDialog.ifname, ip: nicDialog.ip, prefix: nicDialog.prefix, gateway: nicDialog.gateway || undefined
    })
    if (res?.code !== 200) {
      ElMessage.error(res?.message || '配置失败')
      return
    }
    const d = res.data || {}
    if (d.applied) {
      ElMessage.success(`网口 ${d.interface} 已写入实体机并生效（${d.ip}/${d.prefix}${d.gateway ? ' 网关 ' + d.gateway : ''}）`)
    } else {
      ElMessage.error('配置未成功：' + (d.steps || []).join('；'))
    }
    nicDialog.visible = false
    setTimeout(loadInterfaces, 1500)
  } finally {
    nicDialog.saving = false
  }
}

async function runDiag(kind) {
  if (!diagTarget.value.trim()) {
    ElMessage.warning('请输入目标 IP 或域名')
    return
  }
  diagLoading.value = kind
  diagOutput.value = ''
  try {
    const api = kind === 'ping' ? networkApi.ping : networkApi.traceroute
    const res = await api(diagTarget.value.trim())
    if (res?.code !== 200) {
      diagOutput.value = '执行失败：' + (res?.message || '未知错误')
      return
    }
    const d = res.data || {}
    diagOutput.value = `[${d.tool} ${d.target}] ${d.ok ? '成功' : '失败'}\n\n${d.output || '（无输出）'}`
  } finally {
    diagLoading.value = ''
  }
}

/** 在网络管理页应用 NTP 配置（与「时间同步」页共用同一接口与配置） */
async function applyNtpFromNetmgmt() {
  applyingNtp.value = true
  try {
    const res = await settingsApi.ntpApply({ servers: ntp.servers, fallback: ntp.fallback })
    if (res?.code !== 200) {
      ElMessage.error(res?.message || '应用失败')
      return
    }
    if (res.data?.applied) {
      ElMessage.success('NTP 服务器已写入实体机 /etc/systemd/timesyncd.conf 并生效')
    } else {
      ElMessage.warning('NTP 应用未全部成功，请到「时间同步(NTP)」页查看详细步骤')
    }
  } finally {
    applyingNtp.value = false
  }
}

const groupItems = (category) => items.value.filter(i => i.category === category)
const serverList = (s) => String(s || '').split(/[\s,]+/).filter(Boolean)

/** 把后端返回值转换为表单控件类型 */
function toFormValue(it) {
  if (it.type === 'bool') return String(it.value).toLowerCase() === 'true'
  if (it.type === 'number') return Number(it.value) || 0
  return it.value ?? ''
}

async function reload() {
  const res = await settingsApi.all()
  const data = res?.data || {}
  items.value = data.items || []
  system.value = data.system || {}
  Object.assign(ntp, {
    servers: data.ntp?.servers || '',
    fallback: data.ntp?.fallback || '',
    status: data.ntp?.status || {}
  })
  for (const it of items.value) form[it.key] = toFormValue(it)
}

async function loadMyIp() {
  try {
    const res = await settingsApi.myIp()
    myIp.value = res?.data?.ip || ''
  } catch (e) {
    myIp.value = ''
  }
}

async function saveGroup(category) {
  const group = groupItems(category)
  const payload = {}
  for (const it of group) {
    const v = form[it.key]
    payload[it.key] = it.type === 'bool' ? String(Boolean(v)) : String(v ?? '').trim()
  }
  saving.value = true
  try {
    const res = await settingsApi.save(payload)
    if (res?.code !== 200) {
      ElMessage.error(res?.message || '保存失败')
      return
    }
    const keys = res.data?.restartRequiredKeys || []
    if (keys.length) {
      ElMessage.warning(`已保存 ${keys.length} 项；以下配置需重启后端服务生效：${keys.join('、')}`)
    } else {
      ElMessage.success('保存成功，配置已即时生效')
    }
    reload()
  } finally {
    saving.value = false
  }
}

async function refreshNtpStatus() {
  refreshingStatus.value = true
  try {
    const res = await settingsApi.ntpStatus()
    ntp.status = res?.data || {}
  } finally {
    refreshingStatus.value = false
  }
}

async function applyNtp() {
  applyingNtp.value = true
  ntpResult.value = null
  try {
    const res = await settingsApi.ntpApply({ servers: ntp.servers, fallback: ntp.fallback })
    if (res?.code !== 200) {
      ElMessage.error(res?.message || '应用失败')
      return
    }
    ntpResult.value = res.data
    if (res.data?.applied) ElMessage.success('NTP 配置已应用')
    refreshNtpStatus()
  } finally {
    applyingNtp.value = false
  }
}

onMounted(() => {
  reload()
  loadMyIp()
  loadInterfaces()
})
</script>

<style scoped>
.settings-tabs :deep(.el-tabs__header) { margin-bottom: 16px; }
.settings-card {
  background: #fff; border-radius: 8px; padding: 24px 28px;
  box-shadow: 0 1px 4px rgba(0, 0, 0, 0.08);
}
.settings-form { max-width: 900px; }
.item-control { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.item-tag { flex-shrink: 0; }
.item-desc { font-size: 12px; color: #909399; line-height: 1.6; margin-top: 4px; }
.ntp-status-bar {
  display: flex; align-items: center; gap: 12px; flex-wrap: wrap;
  padding: 14px 16px; margin-bottom: 20px;
  background: #f5f8ff; border: 1px solid #d9e4ff; border-radius: 8px;
}
.ntp-tz { font-size: 13px; color: #606266; }
.ntp-tags { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 6px; }
.ntp-tag { font-family: monospace; }
.apply-hint { font-size: 12px; color: #909399; margin-left: 12px; }
.ntp-result { margin-top: 16px; }
.step-line { font-family: monospace; font-size: 12px; white-space: pre-wrap; line-height: 1.7; }

/* 网络管理（网卡/诊断/NTP） */
.netmgmt-status-bar {
  display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  padding: 14px 16px; margin-bottom: 20px;
  background: #f0f9eb; border: 1px solid #c2e7b0; border-radius: 8px;
}
.netmgmt-status-left { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.netmgmt-label { font-size: 13px; color: #606266; }
.netmgmt-ip { font-family: monospace; font-size: 14px; }
.nic-table { margin-bottom: 16px; }
.route-box {
  padding: 12px 16px; margin-bottom: 16px;
  background: #f5f7fa; border: 1px solid #e4e7ed; border-radius: 8px;
}
.route-title { font-size: 13px; font-weight: 600; color: #303133; margin-bottom: 8px; }
.diag-box {
  padding: 12px 16px; margin-bottom: 16px;
  background: #f5f8ff; border: 1px solid #d9e4ff; border-radius: 8px;
}
.diag-controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
.diag-output { width: 100%; }
.diag-output :deep(textarea) { font-family: monospace; font-size: 12px; background: #1e1e1e; color: #d4d4d4; }
.ip-empty { font-size: 12px; color: #909399; }
.netmgmt-alert { margin-top: 12px; }
.mt16 { margin-top: 16px; }

@media (max-width: 767px) {
  .settings-card { padding: 14px; }
  .settings-form { max-width: 100%; }
  .settings-form :deep(.el-form-item__label) { width: auto !important; }
}
</style>
