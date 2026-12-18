// ============================================================
// 前端 Mock 数据：无后端时提供完整演示数据
// ============================================================

const pad = (n) => String(n).padStart(2, '0')
const fmt = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`

// ---------- 大屏概览 ----------
export const overview = {
  totalLogs: 12847392,
  todayLogs: 286451,
  totalAlerts: 3847,
  pendingAlerts: 126,
  assetCount: 328,
  ruleCount: 228,
  onlineAssets: 316,
  complianceScore: 92
}

// ---------- 日志趋势 ----------
export function logTrend(hours = 24) {
  const times = [], logValues = [], alertValues = []
  const now = Date.now()
  for (let i = hours - 1; i >= 0; i--) {
    const d = new Date(now - i * 3600 * 1000)
    times.push(`${pad(d.getHours())}:00`)
    logValues.push(Math.floor(8000 + Math.random() * 12000))
    alertValues.push(Math.floor(20 + Math.random() * 90))
  }
  return { times, logValues, alertValues }
}

// ---------- 攻击类型分布 ----------
export const attackDistribution = [
  { name: '暴力破解', value: 864, level: 4 },
  { name: '账号异常', value: 723, level: 4 },
  { name: 'C&C通信', value: 512, level: 5 },
  { name: '网络攻击', value: 698, level: 4 },
  { name: '恶意代码', value: 385, level: 5 },
  { name: '数据外泄', value: 276, level: 4 },
  { name: '权限提升', value: 341, level: 5 },
  { name: '合规基线', value: 48, level: 2 }
]

// ---------- 威胁等级分布 ----------
export const threatLevelDistribution = [
  { name: '严重(5级)', value: 412, itemStyle: { color: '#d93026' } },
  { name: '高危(4级)', value: 986, itemStyle: { color: '#ff7d00' } },
  { name: '中危(3级)', value: 1423, itemStyle: { color: '#f5c518' } },
  { name: '低危(2级)', value: 726, itemStyle: { color: '#3b82f6' } },
  { name: '信息(1级)', value: 300, itemStyle: { color: '#909399' } }
]

// ---------- 来源国家/地区 ----------
export const geoDistribution = [
  { name: '中国', value: 4521 }, { name: '美国', value: 1832 },
  { name: '俄罗斯', value: 986 }, { name: '德国', value: 412 },
  { name: '巴西', value: 385 }, { name: '印度', value: 342 },
  { name: '韩国', value: 298 }, { name: '其他', value: 521 }
]

// ---------- 日志数据 ----------
const vendors = ['华为', '华三', '思科', '深信服', 'OpenSSH', 'Nginx', 'MySQL', 'Windows', 'Linux']
const logTypes = ['syslog', 'snmp_trap', 'file', 'agent', 'database']
const categories = ['认证失败', '登录事件', '权限提升', '数据库操作', '网络攻击', '配置变更', '系统日志']
const usernames = ['admin', 'root', 'zhangsan', 'lisi', 'operator', 'guest', 'test']
const countries = ['中国-北京', '中国-上海', '美国-洛杉矶', '俄罗斯-莫斯科', '德国-法兰克福', '巴西-圣保罗']
const rawSamples = [
  'Failed password for invalid user admin from 192.168.1.100 port 54321 ssh2',
  'authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=45.33.22.11',
  'Accepted password for root from 10.0.0.5 port 2233 ssh2',
  'SELECT * FROM user_info WHERE id=1 UNION SELECT password FROM admin',
  'POST /login HTTP/1.1 "Mozilla/5.0 sqlmap/1.5" 401 1847',
  '<131>Nov 21 10:23:45 FW-01 %%01SEC/4/ATTACK(l): Detected SYN flood attack from 1.2.3.4',
  'user admin login failed 5 times from 45.33.22.11 within 60 seconds',
  'C&C beacon detected: host 10.0.0.8 connecting to 185.220.101.44:4444',
  'sudo: admin : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash',
  'MySQL access denied for user root@192.168.1.50 (using password: YES)'
]

function randomIP() {
  return `${Math.floor(Math.random() * 200) + 1}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`
}

export function generateLogs(count = 100) {
  const list = []
  const now = Date.now()
  for (let i = 0; i < count; i++) {
    const level = [1, 2, 3, 4, 5][Math.floor(Math.random() * 5)]
    const geo = countries[Math.floor(Math.random() * countries.length)].split('-')
    list.push({
      id: 10000 + i,
      eventId: `EVT${String(i).padStart(8, '0')}`,
      logTime: fmt(new Date(now - i * 1000 * 60 * 3)),
      logType: logTypes[Math.floor(Math.random() * logTypes.length)],
      vendor: vendors[Math.floor(Math.random() * vendors.length)],
      product: '安全审计设备',
      eventName: ['登录失败', '认证成功', '权限变更', 'SQL注入尝试', '攻击拦截', '策略命中'][Math.floor(Math.random() * 6)],
      eventCategory: categories[Math.floor(Math.random() * categories.length)],
      sourceIp: randomIP(),
      destIp: `10.0.${Math.floor(Math.random() * 20)}.${Math.floor(Math.random() * 255)}`,
      sourcePort: Math.floor(Math.random() * 60000) + 1024,
      destPort: [22, 80, 443, 3306, 3389, 8080][Math.floor(Math.random() * 6)],
      protocol: ['TCP', 'UDP', 'HTTP', 'HTTPS'][Math.floor(Math.random() * 4)],
      userName: usernames[Math.floor(Math.random() * usernames.length)],
      hostName: ['FW-01', 'IPS-02', 'WEB-SRV-01', 'DB-SRV-01', 'DC-01'][Math.floor(Math.random() * 5)],
      threatLevel: level,
      riskScore: level * 18 + Math.floor(Math.random() * 10),
      rawMessage: rawSamples[Math.floor(Math.random() * rawSamples.length)],
      geoCountry: geo[0],
      geoCity: geo[1] || ''
    })
  }
  return list
}

export const allLogs = generateLogs(200)

// ---------- 告警数据 ----------
const alertTitles = [
  ['SSH登录暴力破解', '暴力破解', 4], ['异地管理员登录', '账号异常', 5],
  ['C&C矿池通信检测', 'C&C通信', 5], ['SQL注入攻击拦截', '网络攻击', 4],
  ['数据库批量导出', '数据外泄', 5], ['可疑sudo提权', '权限提升', 5],
  ['挖矿程序外联', '恶意代码', 5], ['弱口令登录尝试', '暴力破解', 3],
  ['等保2.0-审计关闭', '合规基线', 4], ['反弹Shell检测', '权限提升', 5],
  ['用户账号爆破', '暴力破解', 4], ['异常DNS隧道', 'C&C通信', 5],
  ['WebShell上传', '权限提升', 5], ['非工作时间登录', '账号异常', 3],
  ['敏感表访问', '数据库审计', 4]
]

export function generateAlerts(count = 60) {
  const list = []
  const now = Date.now()
  for (let i = 0; i < count; i++) {
    const t = alertTitles[Math.floor(Math.random() * alertTitles.length)]
    const geo = countries[Math.floor(Math.random() * countries.length)].split('-')
    list.push({
      id: 5000 + i,
      eventId: `ALT${String(i).padStart(8, '0')}`,
      alertTitle: t[0],
      alertType: t[1],
      threatLevel: t[2],
      ruleId: 100 + Math.floor(Math.random() * 200),
      ruleName: t[0] + '检测规则',
      sourceIp: randomIP(),
      destIp: `10.0.${Math.floor(Math.random() * 20)}.${Math.floor(Math.random() * 255)}`,
      userName: usernames[Math.floor(Math.random() * usernames.length)],
      assetName: ['FW-01', 'WEB-SRV-01', 'DB-SRV-01', 'DC-01'][Math.floor(Math.random() * 4)],
      riskScore: t[2] * 18 + Math.floor(Math.random() * 10),
      geoCountry: geo[0], geoCity: geo[1] || '',
      rawMessage: rawSamples[Math.floor(Math.random() * rawSamples.length)],
      status: [0, 0, 0, 1, 2, 3][Math.floor(Math.random() * 6)],
      handleBy: '',
      eventTime: fmt(new Date(now - i * 1000 * 60 * 8))
    })
  }
  return list
}

export const allAlerts = generateAlerts(80)

// ---------- 规则数据 ----------
const ruleCategories = ['暴力破解', 'C&C通信', '账号异常', '权限提升', '数据外泄', '网络攻击', '恶意代码', '数据库审计', '合规基线', '应用攻击']
const ruleTypes = ['simple', 'threshold', 'correlation', 'aggregate']
const ruleNames = ['Linux登录爆破检测', '恶意域名访问检测', '异地登录关联分析', 'SUID提权检测', '数据库批量导出检测', 'SQL注入攻击检测', '勒索软件行为检测', 'DROP TABLE检测', '等保2.0身份鉴别', 'log4j漏洞利用检测']

export function generateRules(count = 228) {
  const list = []
  for (let i = 0; i < count; i++) {
    const cat = ruleCategories[i % ruleCategories.length]
    const type = ruleTypes[i % ruleTypes.length]
    const level = [2, 3, 4, 5][Math.floor(Math.random() * 4)]
    list.push({
      id: 1000 + i,
      ruleCode: `BUILTIN-${String(i + 1).padStart(3, '0')}`,
      ruleName: `${ruleNames[i % ruleNames.length]} - 变体${Math.floor(i / ruleCategories.length) + 1}`,
      ruleCategory: cat,
      ruleType: type,
      threatLevel: level,
      riskScore: level * 18 + 5,
      conditionExpr: '(?i)fail.*password|authentication failure',
      timeWindow: type === 'simple' ? 0 : 300,
      threshold: type === 'simple' ? 1 : 10,
      description: `${cat}检测规则：基于${type === 'simple' ? '单条特征匹配' : type === 'threshold' ? '时间窗口阈值' : type === 'correlation' ? '多事件关联' : '聚合统计'}`,
      builtin: i < 200 ? 1 : 0,
      enabled: Math.random() > 0.15 ? 1 : 0,
      hitCount: Math.floor(Math.random() * 5000),
      lastHitTime: fmt(new Date(Date.now() - Math.floor(Math.random() * 86400000 * 7))),
      createTime: fmt(new Date(Date.now() - Math.floor(Math.random() * 86400000 * 90)))
    })
  }
  return list
}

export const allRules = generateRules(228)

// ---------- 资产数据 ----------
const assetTypes = ['网络设备', '安全设备', '服务器', '数据库', '应用系统', '终端设备']
const assetVendors = ['华为', '华三', '思科', '深信服', '联想', '戴尔', 'IBM']

export function generateAssets(count = 60) {
  const list = []
  for (let i = 0; i < count; i++) {
    const type = assetTypes[i % assetTypes.length]
    list.push({
      id: 2000 + i,
      assetName: `${type}-${['核心交换机', '边界防火墙', 'Web服务器', '数据库服务器', '业务系统', '办公终端'][i % 6]}-${pad(i + 1)}`,
      assetIp: `10.0.${Math.floor(i / 20)}.${(i % 20) + 10}`,
      assetType: type,
      vendor: assetVendors[i % assetVendors.length],
      model: ['S7706', 'USG6600', 'R740', 'PowerEdge', 'NF5280'][i % 5],
      os: ['CentOS 7.9', 'Windows Server 2019', 'Ubuntu 22.04', 'EulerOS'][i % 4],
      owner: ['张伟', '李娜', '王强', '赵敏'][i % 4],
      importance: [1, 2, 3, 4, 5][Math.floor(Math.random() * 5)],
      status: Math.random() > 0.15 ? 1 : 0,
      location: ['北京数据中心', '上海机房', '广州机房'][i % 3],
      tags: ['核心资产', '重要', '生产环境'][i % 3]
    })
  }
  return list
}

export const allAssets = generateAssets(60)

// ---------- 报表模板 ----------
export const reportTemplates = [
  { code: 'DJCP20', name: '等级保护2.0-安全审计报告', category: '等保2.0', description: '覆盖身份鉴别、访问控制、安全审计等控制项' },
  { code: 'DJCP20-NET', name: '等级保护2.0-网络安全审计', category: '等保2.0', description: '网络层日志与攻击事件审计' },
  { code: 'DJCP20-HOST', name: '等级保护2.0-主机安全审计', category: '等保2.0', description: '主机登录、提权、账号变更审计' },
  { code: 'DJCP20-DB', name: '等级保护2.0-数据库审计', category: '等保2.0', description: '数据库操作与敏感数据访问审计' },
  { code: 'WEEKLY', name: '安全周报', category: '运营报表', description: '本周安全事件趋势与处置情况' },
  { code: 'MONTHLY', name: '安全月报', category: '运营报表', description: '月度安全态势总结' },
  { code: 'INCIDENT', name: '安全事件专项报告', category: '事件报告', description: '单一安全事件完整溯源分析' }
]

// ---------- 合规控制项 ----------
export const controlItems = [
  { item: '身份鉴别', result: '符合', score: 92, desc: '密码复杂度、登录失败处理、双因素认证' },
  { item: '访问控制', result: '符合', score: 88, desc: '最小权限、角色分离、访问控制策略' },
  { item: '安全审计', result: '符合', score: 95, desc: '日志记录完整、留存6个月以上、防篡改' },
  { item: '数据完整性', result: '基本符合', score: 78, desc: '传输完整性校验、存储完整性保护' },
  { item: '数据保密性', result: '符合', score: 90, desc: '传输加密、存储加密' },
  { item: '入侵防范', result: '符合', score: 86, desc: '入侵检测、攻击阻断、漏洞修复' },
  { item: '恶意代码防范', result: '符合', score: 89, desc: '防病毒、恶意代码检测与清除' },
  { item: '剩余信息保护', result: '基本符合', score: 75, desc: '鉴别信息释放、存储空间清除' }
]
