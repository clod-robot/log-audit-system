import request from './request'

export const authApi = {
  login: (data) => request.post('/auth/login', data),
  captcha: () => request.get('/auth/captcha'),
  /** 登录锁定状态：登录页刷新时恢复全屏阻断界面 */
  lockStatus: (username) => request.get('/auth/lock-status', { params: { username } }),
  /** 管理员解锁：清除指定账号的登录失败计数与锁定 */
  unlock: (username) => request.delete(`/auth/lock/${encodeURIComponent(username)}`),
  info: () => request.get('/auth/info'),
  logout: () => request.post('/auth/logout'),
  /** MFA 双因素（等保三级身份鉴别） */
  mfaVerify: (data) => request.post('/auth/mfa/verify', data),
  mfaStatus: () => request.get('/auth/mfa/status'),
  mfaSetup: () => request.post('/auth/mfa/setup'),
  mfaEnable: (code) => request.post('/auth/mfa/enable', { code }),
  mfaDisable: (code) => request.post('/auth/mfa/disable', { code }),
  /** 修改密码：登录后自助改密（传 oldPassword）或强制改密（pwd-change 令牌） */
  changePassword: (data) => request.post('/auth/password/change', data)
}

export const dashboardApi = {
  overview: () => request.get('/dashboard/overview'),
  trend: (hours) => request.get('/dashboard/trend', { params: { hours } }),
  distribution: () => request.get('/dashboard/distribution'),
  attackTypes: () => request.get('/dashboard/attack-types'),
  geo: () => request.get('/dashboard/geo')
}

export const logApi = {
  search: (query, page, size) => request.post('/logs/search', query, { params: { page, size }, timeout: 30000 }),
  detail: (id) => request.get(`/logs/${id}`)
}

/** R5 类 SPL 管道检索（双引擎等价） */
export const pipeApi = {
  run: (pipe, query) => request.post('/logs/pipe', { pipe, query }, { timeout: 60000 })
}

/** R5 保存的检索 */
export const savedSearchApi = {
  list: (page, size) => request.get('/saved-searches', { params: { page, size } }),
  create: (data) => request.post('/saved-searches', data),
  rename: (id, name) => request.put(`/saved-searches/${id}`, { name }),
  remove: (id) => request.delete(`/saved-searches/${id}`),
  run: (id) => request.post(`/saved-searches/${id}/run`, null, { timeout: 60000 })
}

/** R5 定时检索 */
export const scheduledSearchApi = {
  list: (page, size) => request.get('/scheduled-searches', { params: { page, size } }),
  create: (data) => request.post('/scheduled-searches', data),
  toggle: (id, enabled) => request.put(`/scheduled-searches/${id}/toggle`, { enabled }),
  remove: (id) => request.delete(`/scheduled-searches/${id}`),
  runs: (id, page, size) => request.get(`/scheduled-searches/${id}/runs`, { params: { page, size } })
}

export const alertApi = {
  page: (query, page, size) => request.post('/alerts/page', query, { params: { page, size } }),
  handle: (id, data) => request.put(`/alerts/handle/${id}`, data),
  statistics: () => request.get('/alerts/statistics'),
  /** R2 误报治理：真/误报反馈 */
  feedback: (id, data) => request.put(`/alerts/feedback/${id}`, data),
  governanceOverview: (days) => request.get('/alerts/governance/overview', { params: { days } }),
  governanceRules: (days, limit) => request.get('/alerts/governance/rules', { params: { days, limit } })
}

export const ruleApi = {
  page: (params) => request.get('/rules/page', { params }),
  save: (data) => request.post('/rules/save', data),
  statistics: () => request.get('/rules/statistics'),
  toggle: (id, enabled) => request.put(`/rules/toggle/${id}`, null, { params: { enabled } }),
  remove: (id) => request.delete(`/rules/${id}`),
  reload: () => request.post('/rules/reload', null, { timeout: 60000 }),
  /** R2 规则回测（只读 dry-run）：长任务 */
  backtest: (data) => request.post('/detection/backtest', data, { timeout: 120000 }),
  /** R2 Sigma 规则子集导入（dryRun=true 仅预览） */
  sigmaImport: (data) => request.post('/detection/sigma/import', data, { timeout: 60000 })
}

/** R2 事件中心（Incident/Case） */
export const incidentApi = {
  page: (query, page, size) => request.post('/incidents/page', query, { params: { page, size } }),
  statistics: (days) => request.get('/incidents/statistics', { params: { days } }),
  detail: (id) => request.get(`/incidents/${id}`),
  changeStatus: (id, data) => request.put(`/incidents/${id}/status`, data),
  assign: (id, data) => request.put(`/incidents/${id}/assign`, data),
  note: (id, data) => request.post(`/incidents/${id}/note`, data)
}

/** R2 误报治理：告警抑制规则 */
export const suppressionApi = {
  list: (enabled) => request.get('/suppressions', { params: { enabled } }),
  create: (data) => request.post('/suppressions', data),
  update: (id, data) => request.put(`/suppressions/${id}`, data),
  toggle: (id, enabled) => request.put(`/suppressions/${id}/toggle`, null, { params: { enabled } }),
  remove: (id) => request.delete(`/suppressions/${id}`)
}

export const assetApi = {
  page: (params) => request.get('/assets/page', { params }),
  statistics: () => request.get('/assets/statistics'),
  save: (data) => request.post('/assets/save', data),
  remove: (id) => request.delete(`/assets/${id}`),
  discover: (hours = 168, limit = 100) => request.post('/assets/discover', null, { params: { hours, limit }, timeout: 120000 }),
  probe: (limit = 50) => request.post('/assets/probe', null, { params: { limit }, timeout: 120000 }),
  refreshRisk: () => request.post('/assets/refresh-risk', null, { timeout: 120000 }),
  profile: () => request.get('/assets/profile'),
  detail: (id) => request.get(`/assets/${id}/detail`),
  changeLifecycle: (id, status) => request.put(`/assets/${id}/lifecycle`, null, { params: { status } })
}

export const reportApi = {
  templates: () => request.get('/reports/templates'),
  generate: (data) => request.post('/reports/generate', data, { timeout: 120000 }),
  exportPdf: (data) => request.post('/reports/export', data, { responseType: 'blob', timeout: 120000 })
}

/** SSE 一次性连接票据（EventSource 无法携带 Authorization 头） */
export const sseApi = {
  ticket: () => request.post('/sse/ticket')
}

/** 多源异构采集：数据源 / 采集规则 / 云账号 / Agent */
export const collectorApi = {
  datasources: {
    page: (params) => request.get('/collect/datasources/page', { params }),
    save: (data) => request.post('/collect/datasources/save', data),
    remove: (id) => request.delete(`/collect/datasources/${id}`),
    start: (id) => request.post(`/collect/datasources/${id}/start`),
    stop: (id) => request.post(`/collect/datasources/${id}/stop`),
    reload: () => request.post('/collect/datasources/reload', null, { timeout: 60000 }),
    token: (id) => request.post(`/collect/datasources/${id}/token`),
    protocols: () => request.get('/collect/datasources/protocols'),
    updateProtocolPort: (code, port) => request.put(`/collect/datasources/protocols/${code}/port`, { port }),
    tlsCert: () => request.get('/collect/datasources/protocols/SYSLOG_TLS/cert', { responseType: 'blob' }),
    catalog: () => request.get('/collect/datasources/catalog'),
    identify: (data) => request.post('/collect/datasources/identify', data)
  },
  rules: {
    page: (params) => request.get('/collect/rules/page', { params }),
    save: (data) => request.post('/collect/rules/save', data),
    remove: (id) => request.delete(`/collect/rules/${id}`),
    run: (id) => request.post(`/collect/rules/${id}/run`, null, { timeout: 60000 }),
    products: () => request.get('/collect/rules/products')
  },
  cloud: {
    accounts: () => request.get('/cloud/accounts'),
    saveAccount: (data) => request.post('/cloud/accounts/save', data),
    removeAccount: (id) => request.delete(`/cloud/accounts/${id}`),
    providers: () => request.get('/cloud/providers'),
    products: () => request.get('/cloud/products'),
    resources: (params) => request.get('/cloud/resources/page', { params })
  },
  agents: {
    page: (params) => request.get('/collect/agents/page', { params }),
    resetToken: (id) => request.post(`/collect/agents/${id}/token`),
    remove: (id) => request.delete(`/collect/agents/${id}`)
  }
}

/** 日志范式化：解析统计与 200+ 维度字典 */
export const normalizerApi = {
  stats: () => request.get('/normalize/stats'),
  dimensions: (category) => request.get('/normalize/dimensions', { params: { category } }),
  test: (data) => request.post('/normalize/test', data)
}

/** 全生命周期存储：归档 / 校验 / 备份 / 留存 / 容量 */
export const storageLifecycleApi = {
  status: () => request.get('/storage/lifecycle/status'),
  archives: (params) => request.get('/storage/lifecycle/archives', { params }),
  archive: (date) => request.post('/storage/lifecycle/archive', null, { params: date ? { date } : {}, timeout: 120000 }),
  verifyAll: () => request.post('/storage/lifecycle/verify', null, { timeout: 120000 }),
  verify: (archiveId) => request.post(`/storage/lifecycle/verify/${archiveId}`, null, { timeout: 120000 }),
  backupAll: () => request.post('/storage/lifecycle/backup', null, { timeout: 120000 }),
  backup: (archiveId) => request.post(`/storage/lifecycle/backup/${archiveId}`, null, { timeout: 120000 }),
  purge: () => request.post('/storage/lifecycle/retention/purge', null, { timeout: 120000 }),
  capacity: () => request.get('/storage/lifecycle/capacity'),
  addVolume: (path) => request.post('/storage/lifecycle/capacity/volumes', null, { params: { path }, timeout: 60000 }),
  restore: (archiveId, limit = 100) => request.get(`/storage/lifecycle/archives/${archiveId}/restore`, { params: { limit }, timeout: 120000 })
}

/** 系统设置：基础 / 网络接入 / 网络管理(网卡+诊断+NTP) / NTP 时间同步 */
export const settingsApi = {
  all: () => request.get('/settings'),
  save: (items) => request.put('/settings', { items }),
  myIp: () => request.get('/settings/my-ip'),
  ntpStatus: () => request.get('/settings/ntp/status'),
  ntpApply: (data) => request.post('/settings/ntp/apply', data, { timeout: 60000 })
}

/** 网络管理：网卡识别 / 网口 IP 设置（同步实体机）/ 诊断工具 */
export const networkApi = {
  interfaces: () => request.get('/network/interfaces'),
  applyInterface: (params) => request.post('/network/interface/apply', null, { params }),
  ping: (target) => request.post('/network/diag/ping', null, { params: { target }, timeout: 60000 }),
  traceroute: (target) => request.post('/network/diag/traceroute', null, { params: { target }, timeout: 60000 })
}

/** 检索引擎：状态 / 索引与分词器管理（ES 版：蓝绿重建 + 原子切别名） */
export const searchApi = {
  status: () => request.get('/search/status'),
  esStatus: () => request.get('/search/es/status'),
  reindex: () => request.post('/search/es/reindex', null, { timeout: 120000 }),
  reanalyze: (analyzer) => request.post('/search/es/reanalyze', null, { params: { analyzer }, timeout: 120000 })
}

/** 威胁情报：IOC 库 / 情报源 / 命中记录 / ATT&CK 覆盖度 */
export const threatIntelApi = {
  iocs: (params) => request.get('/threat-intel/iocs', { params }),
  addIoc: (data) => request.post('/threat-intel/iocs', data),
  deleteIoc: (id) => request.delete(`/threat-intel/iocs/${id}`),
  importIocs: (data) => request.post('/threat-intel/iocs/import', data, { timeout: 60000 }),
  feeds: () => request.get('/threat-intel/feeds'),
  saveFeed: (data) => request.post('/threat-intel/feeds', data),
  toggleFeed: (id, enabled) => request.put(`/threat-intel/feeds/${id}/toggle`, null, { params: { enabled } }),
  pullFeed: (code) => request.post(`/threat-intel/feeds/pull/${code}`, null, { timeout: 60000 }),
  hits: (params) => request.get('/threat-intel/hits', { params }),
  overview: () => request.get('/threat-intel/overview'),
  tactics: () => request.get('/threat-intel/attack-tactics'),
  refresh: () => request.post('/threat-intel/refresh', null, { timeout: 120000 })
}

/** 多维度关联分析：跨设备事件链还原 */
export const correlationApi = {
  chains: (params) => request.get('/correlation/chains', { params }),
  detail: (id) => request.get(`/correlation/chains/${id}`),
  analyze: (hours) => request.post('/correlation/analyze', null, { params: { hours }, timeout: 120000 }),
  statistics: () => request.get('/correlation/statistics')
}

/** 预置安全场景：5大类50+场景 + CIS 最佳实践规则 */
export const scenarioApi = {
  list: (params) => request.get('/scenario/list', { params }),
  overview: () => request.get('/scenario/overview'),
  toggle: (code, enabled) => request.put(`/scenario/toggle/${code}`, null, { params: { enabled } }),
  cisRules: (params) => request.get('/scenario/cis', { params }),
  reload: () => request.post('/scenario/reload', null, { timeout: 60000 })
}

/** 异常行为识别：基线建模 + 偏离检测 */
export const behaviorApi = {
  baselines: (params) => request.get('/behavior/baselines', { params }),
  baselineDetail: (id) => request.get(`/behavior/baselines/${id}`),
  anomalies: (params) => request.get('/behavior/anomalies', { params }),
  handle: (id, status) => request.put(`/behavior/anomalies/handle/${id}`, null, { params: { status } }),
  train: () => request.post('/behavior/train', null, { timeout: 120000 }),
  summary: () => request.get('/behavior/summary')
}

/** R3 UEBA：实体风险榜 / 因子明细 / 模型训练与审计 */
export const uebaApi = {
  summary: () => request.get('/ueba/risk/summary'),
  entities: (params) => request.get('/ueba/risk/entities', { params }),
  top: (params) => request.get('/ueba/risk/top', { params }),
  entity: (params) => request.get('/ueba/risk/detail', { params }),
  recalc: () => request.post('/ueba/risk/recalc', null, { timeout: 120000 }),
  models: () => request.get('/ueba/models'),
  train: () => request.post('/ueba/models/train', null, { timeout: 120000 }),
  toggle: (code, enabled) => request.put(`/ueba/models/${code}/toggle`, null, { params: { enabled } }),
  states: (code, params) => request.get(`/ueba/models/${code}/states`, { params })
}

/** 通知中心：消息 / 渠道 / 策略 */
export const notificationApi = {
  summary: () => request.get('/notifications/summary'),
  messages: (params) => request.get('/notifications/messages', { params }),
  markRead: (id) => request.put(`/notifications/messages/read/${id}`),
  readAll: () => request.put('/notifications/messages/read-all'),
  channels: () => request.get('/notifications/channels'),
  saveChannel: (data) => request.post('/notifications/channels/save', data),
  toggleChannel: (id, enabled) => request.put(`/notifications/channels/toggle/${id}`, null, { params: { enabled } }),
  testChannel: (id) => request.post(`/notifications/channels/test/${id}`),
  policies: () => request.get('/notifications/policies'),
  savePolicy: (data) => request.post('/notifications/policies/save', data),
  togglePolicy: (id, enabled) => request.put(`/notifications/policies/toggle/${id}`, null, { params: { enabled } })
}

/** 事件溯源：200+ 条件检索 / 原文 / 时间轴 / 取证导出 */
export const forensicApi = {
  search: (query, page, size) => request.post('/forensic/search', query, { params: { page, size }, timeout: 60000 }),
  raw: (id) => request.get(`/forensic/raw/${id}`),
  timeline: (query) => request.post('/forensic/timeline', query, { timeout: 60000 }),
  export: (payload) => request.post('/forensic/export', payload, { responseType: 'blob', timeout: 120000 }),
  saveHistory: (data) => request.post('/forensic/history', data),
  history: (params) => request.get('/forensic/history', { params }),
  removeHistory: (id) => request.delete(`/forensic/history/${id}`)
}

/** 合规管理：四大标准 / 检查项 / 动态评估 */
export const complianceApi = {
  standards: () => request.get('/compliance/standards'),
  overview: () => request.get('/compliance/overview'),
  evaluate: (standardCode) => request.post('/compliance/evaluate', null, { params: { standardCode }, timeout: 120000 }),
  checks: (params) => request.get('/compliance/checks', { params }),
  domains: (standardCode) => request.get('/compliance/domains', { params: { standardCode } }),
  history: (params) => request.get('/compliance/history', { params }),
  reload: () => request.post('/compliance/reload', null, { timeout: 60000 })
}

/** 报表中心：1080 模板 / 生成 / PDF / Word 导出 */
export const reportHubApi = {
  facets: () => request.get('/reports/catalog/facets'),
  list: (params) => request.get('/reports/catalog', { params }),
  generate: (data) => request.post('/reports/catalog/generate', data, { timeout: 120000 }),
  exportPdf: (data) => request.post('/reports/catalog/export/pdf', data, { responseType: 'blob', timeout: 120000 }),
  exportWord: (data) => request.post('/reports/catalog/export/word', data, { responseType: 'blob', timeout: 120000 }),
  records: (params) => request.get('/reports/catalog/records', { params })
}

/** 自定义报表：设计器 / 预览 / 导出 */
export const customReportApi = {
  dictionary: () => request.get('/custom-reports/dictionary'),
  list: (keyword) => request.get('/custom-reports/list', { params: { keyword } }),
  save: (data) => request.post('/custom-reports/save', data),
  toggle: (id, enabled) => request.put(`/custom-reports/toggle/${id}`, null, { params: { enabled } }),
  remove: (id) => request.delete(`/custom-reports/${id}`),
  run: (data) => request.post('/custom-reports/run', data, { timeout: 60000 }),
  exportCsv: (data) => request.post('/custom-reports/export/csv', data, { responseType: 'blob', timeout: 120000 }),
  exportWord: (data) => request.post('/custom-reports/export/word', data, { responseType: 'blob', timeout: 120000 })
}

/** 响应联动：动作 / 策略 / 执行记录 */
export const responseApi = {
  summary: () => request.get('/response/summary'),
  actions: () => request.get('/response/actions'),
  saveAction: (data) => request.post('/response/actions/save', data),
  toggleAction: (id, enabled) => request.put(`/response/actions/toggle/${id}`, null, { params: { enabled } }),
  testAction: (id) => request.post(`/response/actions/test/${id}`, null, { timeout: 60000 }),
  rules: () => request.get('/response/rules'),
  saveRule: (data) => request.post('/response/rules/save', data),
  toggleRule: (id, enabled) => request.put(`/response/rules/toggle/${id}`, null, { params: { enabled } }),
  executions: (params) => request.get('/response/executions', { params }),
  execute: (alertId, actionId) => request.post('/response/execute', null, { params: { alertId, actionId }, timeout: 60000 })
}

/** 态势感知：日志 / 资产 / 告警 / 合规 / 报表多维综合 */
export const situationApi = {
  all: () => request.get('/situation/all'),
  overview: () => request.get('/situation/overview'),
  retention: () => request.get('/situation/retention'),
  assetLevel: () => request.get('/situation/asset-level'),
  alertCompliance: () => request.get('/situation/alert-compliance'),
  topRiskAssets: () => request.get('/situation/top-risk-assets')
}

/** 分级分权：用户 / 角色 / 数据范围 */
export const accessApi = {
  users: () => request.get('/access/users'),
  saveUser: (data) => request.post('/access/users/save', data),
  toggleUser: (id, status) => request.put(`/access/users/${id}/status`, null, { params: { status } }),
  roles: () => request.get('/access/roles'),
  permissions: () => request.get('/access/permissions'),
  saveRole: (data) => request.post('/access/roles/save', data),
  removeRole: (id) => request.delete(`/access/roles/${id}`),
  my: () => request.get('/access/my'),
  check: (permission) => request.get('/access/check', { params: { permission } })
}

/** 分布式节点：注册 / 心跳 / 集中监控 */
export const clusterApi = {
  nodes: () => request.get('/cluster/nodes'),
  summary: () => request.get('/cluster/summary'),
  save: (data) => request.post('/cluster/nodes/save', data),
  remove: (id) => request.delete(`/cluster/nodes/${id}`),
  heartbeat: (data) => request.post('/cluster/heartbeat', data),
  heartbeats: (nodeCode, limit = 100) => request.get('/cluster/heartbeats', { params: { nodeCode, limit } })
}

/** 三权分立-审计监督：操作日志 / 监督概览 / 权限矩阵 / 密码策略查看 */
export const govApi = {
  operationLogs: (params) => request.get('/gov/operation-logs', { params }),
  supervision: () => request.get('/gov/supervision'),
  matrix: () => request.get('/gov/matrix'),
  passwordPolicy: () => request.get('/gov/password-policy')
}

/** R4 SOAR 剧本编排：动作目录 / 剧本 / 执行轨迹 / 人工审批 / 概览 / CSV 导出 */
export const soarApi = {
  summary: (days) => request.get('/soar/summary', { params: { days } }),
  actions: () => request.get('/soar/actions'),
  saveAction: (data) => request.post('/soar/actions/save', data),
  toggleAction: (id, enabled) => request.put(`/soar/actions/${id}/toggle`, null, { params: { enabled } }),
  deleteAction: (id) => request.delete(`/soar/actions/${id}`),
  playbooks: () => request.get('/soar/playbooks'),
  playbook: (id) => request.get(`/soar/playbooks/${id}`),
  savePlaybook: (data) => request.post('/soar/playbooks/save', data),
  togglePlaybook: (id, enabled) => request.put(`/soar/playbooks/${id}/toggle`, null, { params: { enabled } }),
  deletePlaybook: (id) => request.delete(`/soar/playbooks/${id}`),
  runPlaybook: (id, alertId, dryRun) => request.post(`/soar/playbooks/${id}/run`, null, { params: { alertId, dryRun }, timeout: 120000 }),
  executions: (params) => request.get('/soar/executions', { params }),
  executionDetail: (id) => request.get(`/soar/executions/${id}`),
  cancelExecution: (id) => request.post(`/soar/executions/${id}/cancel`, null, { timeout: 30000 }),
  cleanupExecutions: () => request.post('/soar/executions/cleanup', null, { timeout: 60000 }),
  exportExecutions: (params) => request.get('/soar/executions/export', { params, responseType: 'blob', timeout: 60000 }),
  approvals: (params) => request.get('/soar/approvals', { params }),
  decide: (id, data) => request.post(`/soar/approvals/${id}/decide`, data, { timeout: 60000 }),
  exportApprovals: (params) => request.get('/soar/approvals/export', { params, responseType: 'blob', timeout: 60000 })
}
