<template>
  <div class="page-container">
    <el-tabs v-model="activeTab" class="collector-tabs" @tab-change="onTabChange">
      <!-- ==================== 数据源 ==================== -->
      <el-tab-pane label="采集数据源" name="datasource">
        <el-row :gutter="16" class="stat-row">
          <el-col :xs="12" :sm="6">
            <div class="stat-card">
              <div class="stat-icon" style="background:linear-gradient(135deg,#1a56db,#409eff)"><el-icon :size="24"><Connection /></el-icon></div>
              <div class="stat-info"><div class="stat-value">{{ dsTotal }}</div><div class="stat-label">接入数据源</div></div>
            </div>
          </el-col>
          <el-col :xs="12" :sm="6">
            <div class="stat-card">
              <div class="stat-icon" style="background:linear-gradient(135deg,#009688,#4caf50)"><el-icon :size="24"><Cpu /></el-icon></div>
              <div class="stat-info"><div class="stat-value">{{ catalog.brandCount || 0 }}</div><div class="stat-label">覆盖品牌</div></div>
            </div>
          </el-col>
          <el-col :xs="12" :sm="6">
            <div class="stat-card">
              <div class="stat-icon" style="background:linear-gradient(135deg,#ff7d00,#ffb74d)"><el-icon :size="24"><Monitor /></el-icon></div>
              <div class="stat-info"><div class="stat-value">{{ catalog.modelCount || 0 }}</div><div class="stat-label">覆盖型号</div></div>
            </div>
          </el-col>
          <el-col :xs="12" :sm="6">
            <div class="stat-card">
              <div class="stat-icon" style="background:linear-gradient(135deg,#7c4dff,#b388ff)"><el-icon :size="24"><Promotion /></el-icon></div>
              <div class="stat-info"><div class="stat-value">{{ protocolCount }}</div><div class="stat-label">采集协议</div></div>
            </div>
          </el-col>
        </el-row>

        <div class="search-bar">
          <el-form :inline="true" :model="dsQuery">
            <el-form-item label="关键词">
              <el-input v-model="dsQuery.keyword" placeholder="名称/IP/厂商/型号" clearable style="width:200px" />
            </el-form-item>
            <el-form-item label="协议">
              <el-select v-model="dsQuery.protocol" placeholder="全部" clearable style="width:170px">
                <el-option v-for="p in protocols" :key="p.code" :label="p.label" :value="p.code" />
              </el-select>
            </el-form-item>
            <el-form-item label="状态">
              <el-select v-model="dsQuery.enabled" placeholder="全部" clearable style="width:120px">
                <el-option label="启用" :value="1" />
                <el-option label="停用" :value="0" />
              </el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" icon="Search" @click="searchDs">查询</el-button>
              <el-button type="success" icon="Plus" @click="openAddDs">新增数据源</el-button>
              <el-button icon="Refresh" @click="reloadAll">重新加载通道</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="table-card">
          <el-table :data="dsList" border stripe size="small" style="width:100%" v-loading="dsLoading">
            <el-table-column prop="sourceName" label="数据源名称" min-width="180" show-overflow-tooltip />
            <el-table-column prop="protocol" label="协议" width="110">
              <template #default="{ row }"><el-tag size="small" effect="plain">{{ protocolLabel(row.protocol) }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="assetCategory" label="资产类型" width="100" />
            <el-table-column prop="vendor" label="厂商" width="100" show-overflow-tooltip />
            <el-table-column prop="host" label="地址" min-width="140" show-overflow-tooltip />
            <el-table-column prop="port" label="端口" width="70" align="center" />
            <el-table-column prop="collectedCount" label="采集量" width="90" align="right" />
            <el-table-column prop="healthStatus" label="健康度" width="90" align="center">
              <template #default="{ row }">
                <el-tag :type="row.healthStatus === 1 ? 'success' : 'danger'" size="small">
                  {{ row.healthStatus === 1 ? '正常' : '异常' }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="enabled" label="启用" width="80" align="center">
              <template #default="{ row }">
                <el-switch :model-value="row.enabled === 1" @change="toggleDs(row)" />
              </template>
            </el-table-column>
            <el-table-column prop="lastHeartbeat" label="最后采集" width="160" />
            <el-table-column label="操作" width="230" fixed="right">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="editDs(row)">编辑</el-button>
                <el-button v-if="isTokenProtocol(row.protocol)" link type="warning" size="small" @click="rotateDsToken(row)">令牌</el-button>
                <el-button link type="success" size="small" @click="startDs(row)">启动</el-button>
                <el-button link type="danger" size="small" @click="deleteDs(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
          <div class="pagination">
            <el-pagination v-model:current-page="dsPage" v-model:page-size="dsSize" :total="dsTotal"
              :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
              @current-change="loadDs" @size-change="loadDs" />
          </div>
        </div>
      </el-tab-pane>

      <!-- ==================== 采集规则 ==================== -->
      <el-tab-pane label="自动化编排" name="rule">
        <el-alert type="info" :closable="false" show-icon class="tip-alert"
          title="按“全部资源 / 实例过滤 / 属性过滤”三种模式自动发现云上新增实例，发现后按间隔自动建源并实时采集。" />

        <div class="search-bar">
          <el-form :inline="true" :model="ruleQuery">
            <el-form-item label="规则名称">
              <el-input v-model="ruleQuery.keyword" placeholder="规则名称" clearable style="width:200px" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" icon="Search" @click="searchRules">查询</el-button>
              <el-button type="success" icon="Plus" @click="openAddRule">新增规则</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="table-card">
          <el-table :data="ruleList" border stripe size="small" style="width:100%" v-loading="ruleLoading">
            <el-table-column prop="ruleName" label="规则名称" min-width="160" show-overflow-tooltip />
            <el-table-column prop="provider" label="云厂商" width="100" />
            <el-table-column prop="productCode" label="云产品" width="120" />
            <el-table-column prop="scopeType" label="匹配模式" width="120">
              <template #default="{ row }">
                <el-tag size="small" :type="scopeTagType(row.scopeType)">{{ scopeLabel(row.scopeType) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="regionScope" label="区域" width="110" show-overflow-tooltip />
            <el-table-column prop="intervalSec" label="间隔(秒)" width="90" align="center" />
            <el-table-column prop="discoveredCount" label="发现资源" width="90" align="right" />
            <el-table-column prop="enabled" label="启用" width="80" align="center">
              <template #default="{ row }">
                <el-tag :type="row.enabled === 1 ? 'success' : 'info'" size="small">{{ row.enabled === 1 ? '启用' : '停用' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="lastRunTime" label="最近执行" width="160" />
            <el-table-column label="操作" width="190" fixed="right">
              <template #default="{ row }">
                <el-button link type="success" size="small" @click="runRule(row)">立即执行</el-button>
                <el-button link type="primary" size="small" @click="editRule(row)">编辑</el-button>
                <el-button link type="danger" size="small" @click="deleteRule(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
          <div class="pagination">
            <el-pagination v-model:current-page="rulePage" v-model:page-size="ruleSize" :total="ruleTotal"
              :page-sizes="[20,50]" layout="total, sizes, prev, pager, next"
              @current-change="loadRules" @size-change="loadRules" />
          </div>
        </div>
      </el-tab-pane>

      <!-- ==================== 云账号 ==================== -->
      <el-tab-pane label="云账号" name="cloud">
        <div class="search-bar">
          <el-form :inline="true">
            <el-form-item>
              <el-button type="success" icon="Plus" @click="openAddCloud">新增云账号</el-button>
              <span class="hint-text">AK/SK 使用 AES-GCM 加密存储，支持跨账号 AssumeRole 与跨区域汇总。</span>
            </el-form-item>
          </el-form>
        </div>

        <div class="table-card">
          <el-table :data="cloudList" border stripe size="small" style="width:100%" v-loading="cloudLoading">
            <el-table-column prop="accountName" label="账号名称" min-width="160" show-overflow-tooltip />
            <el-table-column prop="provider" label="云厂商" width="100" />
            <el-table-column prop="accountId" label="账号ID" min-width="150" show-overflow-tooltip />
            <el-table-column prop="accessKeyId" label="AccessKeyId" min-width="180" show-overflow-tooltip />
            <el-table-column prop="roleArn" label="跨账号角色" min-width="180" show-overflow-tooltip />
            <el-table-column prop="regionScope" label="区域范围" width="120" show-overflow-tooltip />
            <el-table-column prop="status" label="状态" width="90" align="center">
              <template #default="{ row }">
                <el-tag :type="row.status === 1 ? 'success' : 'danger'" size="small">{{ row.status === 1 ? '正常' : '异常' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="lastSyncTime" label="最近同步" width="160" />
            <el-table-column label="操作" width="130" fixed="right">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="editCloud(row)">编辑</el-button>
                <el-button link type="danger" size="small" @click="deleteCloud(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <!-- ==================== Agent ==================== -->
      <el-tab-pane label="Agent 代理" name="agent">
        <el-alert type="info" :closable="false" show-icon class="tip-alert"
          title="Agent 适用于无法被动接收日志的内网主机/数据库/中间件：注册后主动心跳并批量上报，令牌仅存 SHA-256 摘要。" />
        <div class="api-hint">
          <div class="api-line">注册：curl -X POST /api/agent/register -H "Content-Type: application/json" -d '{"agentName":"db-01","hostIp":"10.0.0.5","enrollToken":"&lt;接入口令&gt;"}'</div>
          <div class="api-line">上报：curl -X POST /api/agent/logs -H "X-Agent-Id: &lt;id&gt;" -H "X-Agent-Token: &lt;token&gt;" -H "Content-Type: application/json" -d '{"logs":["..."]}'</div>
          <div class="api-line">HTTP 推送：curl -X POST /api/ingest/http -H "X-Ingest-Token: &lt;令牌&gt;" -H "Content-Type: text/plain" --data-binary @app.log</div>
        </div>

        <div class="search-bar">
          <el-form :inline="true" :model="agentQuery">
            <el-form-item label="关键词">
              <el-input v-model="agentQuery.keyword" placeholder="名称/IP/主机名/ID" clearable style="width:200px" />
            </el-form-item>
            <el-form-item label="状态">
              <el-select v-model="agentQuery.status" placeholder="全部" clearable style="width:120px">
                <el-option label="在线" :value="1" />
                <el-option label="离线" :value="0" />
              </el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" icon="Search" @click="searchAgents">查询</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="table-card">
          <el-table :data="agentList" border stripe size="small" style="width:100%" v-loading="agentLoading">
            <el-table-column prop="agentName" label="Agent 名称" min-width="150" show-overflow-tooltip />
            <el-table-column prop="agentId" label="Agent ID" min-width="200" show-overflow-tooltip />
            <el-table-column prop="hostIp" label="主机IP" width="130" />
            <el-table-column prop="hostName" label="主机名" width="140" show-overflow-tooltip />
            <el-table-column prop="os" label="系统" width="110" />
            <el-table-column prop="version" label="版本" width="90" />
            <el-table-column prop="logCount" label="上报量" width="90" align="right" />
            <el-table-column prop="status" label="状态" width="80" align="center">
              <template #default="{ row }">
                <el-tag :type="row.status === 1 ? 'success' : 'info'" size="small">{{ row.status === 1 ? '在线' : '离线' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="lastHeartbeat" label="最后心跳" width="160" />
            <el-table-column label="操作" width="170" fixed="right">
              <template #default="{ row }">
                <el-button link type="warning" size="small" @click="resetAgentToken(row)">重置令牌</el-button>
                <el-button link type="danger" size="small" @click="deleteAgent(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
          <div class="pagination">
            <el-pagination v-model:current-page="agentPage" v-model:page-size="agentSize" :total="agentTotal"
              :page-sizes="[20,50]" layout="total, sizes, prev, pager, next"
              @current-change="loadAgents" @size-change="loadAgents" />
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>

    <!-- 数据源编辑 -->
    <el-dialog v-model="dsDialog" :title="dsIsEdit ? '编辑数据源' : '新增数据源'" width="640px">
      <el-form :model="dsForm" label-width="96px" ref="dsFormRef" :rules="dsRules">
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12"><el-form-item label="数据源名称" prop="sourceName"><el-input v-model="dsForm.sourceName" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12">
            <el-form-item label="采集协议" prop="protocol">
              <el-select v-model="dsForm.protocol" style="width:100%">
                <el-option v-for="p in protocols" :key="p.code" :label="p.label + (p.available ? '' : '（未就绪）')"
                  :value="p.code" :disabled="!p.available" />
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12">
            <el-form-item label="资产类型">
              <el-select v-model="dsForm.assetCategory" style="width:100%" allow-create filterable>
                <el-option v-for="c in assetCategories" :key="c" :label="c" :value="c" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="厂商"><el-input v-model="dsForm.vendor" /></el-form-item></el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12"><el-form-item label="产品"><el-input v-model="dsForm.product" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="型号"><el-input v-model="dsForm.model" /></el-form-item></el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12"><el-form-item label="主机地址"><el-input v-model="dsForm.host" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="端口"><el-input-number v-model="dsForm.port" :min="0" :max="65535" controls-position="right" style="width:100%" /></el-form-item></el-col>
        </el-row>
        <el-form-item label="协议参数">
          <el-input v-model="dsForm.configJson" type="textarea" :rows="6" :placeholder="configPlaceholder" />
        </el-form-item>
        <el-form-item label="启用">
          <el-switch v-model="dsForm.enabled" :active-value="1" :inactive-value="0" />
        </el-form-item>
        <el-form-item label="备注"><el-input v-model="dsForm.remark" type="textarea" :rows="2" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dsDialog=false">取消</el-button>
        <el-button type="primary" @click="saveDs">保存</el-button>
      </template>
    </el-dialog>

    <!-- 令牌展示 -->
    <el-dialog v-model="tokenDialog" title="接入令牌" width="520px">
      <el-alert type="warning" :closable="false" show-icon title="明文令牌仅显示一次，请立即保存。" />
      <el-input v-model="tokenValue" readonly class="token-input">
        <template #append><el-button @click="copyToken">复制</el-button></template>
      </el-input>
      <div class="token-hint">数据源：{{ tokenDatasource }}</div>
    </el-dialog>

    <!-- 规则编辑 -->
    <el-dialog v-model="ruleDialog" :title="ruleIsEdit ? '编辑采集规则' : '新增采集规则'" width="660px">
      <el-form :model="ruleForm" label-width="110px" ref="ruleFormRef" :rules="ruleRules">
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12"><el-form-item label="规则名称" prop="ruleName"><el-input v-model="ruleForm.ruleName" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12">
            <el-form-item label="云账号" prop="cloudAccountId">
              <el-select v-model="ruleForm.cloudAccountId" style="width:100%" @change="onAccountChange">
                <el-option v-for="a in accounts" :key="a.id" :label="`${a.accountName}（${a.provider}）`" :value="a.id" />
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12">
            <el-form-item label="云产品" prop="productCode">
              <el-select v-model="ruleForm.productCode" style="width:100%" filterable>
                <el-option v-for="p in products" :key="p.code" :label="`${p.name}（${p.code}）`" :value="p.code" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="区域范围"><el-input v-model="ruleForm.regionScope" placeholder="ALL 或 cn-hangzhou,cn-beijing" /></el-form-item></el-col>
        </el-row>
        <el-form-item label="匹配模式" prop="scopeType">
          <el-radio-group v-model="ruleForm.scopeType">
            <el-radio-button label="ALL">全部资源</el-radio-button>
            <el-radio-button label="INSTANCE_FILTER">实例过滤</el-radio-button>
            <el-radio-button label="ATTRIBUTE_FILTER">属性过滤</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <el-form-item v-if="ruleForm.scopeType === 'INSTANCE_FILTER'" label="实例 ID">
          <el-input v-model="ruleForm.instanceIds" type="textarea" :rows="3" placeholder="逗号分隔，如 i-bp1abc,i-bp2def" />
        </el-form-item>
        <el-form-item v-if="ruleForm.scopeType === 'ATTRIBUTE_FILTER'" label="过滤条件">
          <el-input v-model="ruleForm.attributeFilter" type="textarea" :rows="4"
            placeholder='JSON，如 {"region":"cn-hangzhou","engine":"MySQL","nameRegex":"prod-.*"}' />
        </el-form-item>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12"><el-form-item label="发现间隔(秒)"><el-input-number v-model="ruleForm.intervalSec" :min="60" :step="60" controls-position="right" style="width:100%" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12">
            <el-form-item label="自动建源">
              <el-switch v-model="ruleForm.autoCreate" :active-value="1" :inactive-value="0" />
              <el-switch v-model="ruleForm.enabled" :active-value="1" :inactive-value="0" active-text="启用规则" class="rule-enabled-switch" />
            </el-form-item>
          </el-col>
        </el-row>
      </el-form>
      <template #footer>
        <el-button @click="ruleDialog=false">取消</el-button>
        <el-button type="primary" @click="saveRule">保存</el-button>
      </template>
    </el-dialog>

    <!-- 云账号编辑 -->
    <el-dialog v-model="cloudDialog" :title="cloudIsEdit ? '编辑云账号' : '新增云账号'" width="620px">
      <el-form :model="cloudForm" label-width="110px" ref="cloudFormRef" :rules="cloudRules">
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12"><el-form-item label="账号名称" prop="accountName"><el-input v-model="cloudForm.accountName" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12">
            <el-form-item label="云厂商" prop="provider">
              <el-select v-model="cloudForm.provider" style="width:100%" @change="onProviderChange">
                <el-option v-for="p in providers" :key="p.provider" :label="p.provider" :value="p.provider" />
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12"><el-form-item label="云账号ID"><el-input v-model="cloudForm.accountId" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="区域范围"><el-input v-model="cloudForm.regionScope" placeholder="ALL 或逗号分隔" /></el-form-item></el-col>
        </el-row>
        <el-form-item label="AccessKeyId" prop="accessKeyId"><el-input v-model="cloudForm.accessKeyId" /></el-form-item>
        <el-form-item label="AccessKeySecret">
          <el-input v-model="cloudForm.accessKeySecret" type="password" show-password
            :placeholder="cloudIsEdit ? '留空则保持原密钥不变' : '请输入 AccessKeySecret'" />
        </el-form-item>
        <el-form-item label="跨账号角色"><el-input v-model="cloudForm.roleArn" placeholder="roleArn（可选，跨账号汇总时填写）" /></el-form-item>
        <el-form-item label="自定义地址"><el-input v-model="cloudForm.endpoint" placeholder="私有云/专有云 Endpoint（可选）" /></el-form-item>
        <el-form-item label="启用">
          <el-switch v-model="cloudForm.enabled" :active-value="1" :inactive-value="0" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="cloudDialog=false">取消</el-button>
        <el-button type="primary" @click="saveCloud">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { collectorApi } from '@/api'

const activeTab = ref('datasource')

// ---------- 通用元数据 ----------
const protocols = ref([])
const catalog = reactive({ brandCount: 0, modelCount: 0 })
const protocolCount = computed(() => protocols.value.filter(p => p.available).length)
const assetCategories = ['网络设备', '安全设备', '主机', '数据库', '中间件', '业务系统', '云产品']

function protocolLabel(code) {
  const p = protocols.value.find(x => x.code === code)
  return p ? p.label : code
}
function isTokenProtocol(code) {
  return code === 'HTTP' || code === 'AGENT'
}

async function loadMeta() {
  try {
    const [p, c] = await Promise.all([collectorApi.datasources.protocols(), collectorApi.datasources.catalog()])
    protocols.value = p?.data || []
    const data = c?.data || {}
    catalog.brandCount = Number(data.brandCount || 0)
    catalog.modelCount = Number(data.modelCount || 0)
  } catch (e) { /* 元数据失败不阻塞主流程 */ }
}

// ---------- 数据源 ----------
const dsQuery = reactive({ keyword: '', protocol: '', enabled: '' })
const dsPage = ref(1), dsSize = ref(20), dsTotal = ref(0)
const dsList = ref([]), dsLoading = ref(false)
const dsDialog = ref(false), dsIsEdit = ref(false), dsFormRef = ref()
const emptyDs = {
  id: null, sourceName: '', protocol: 'SYSLOG_UDP', assetCategory: '网络设备',
  vendor: '', product: '', model: '', host: '', port: 514,
  configJson: '', enabled: 1, remark: ''
}
const dsForm = reactive({ ...emptyDs })
const dsRules = {
  sourceName: [{ required: true, message: '请输入数据源名称', trigger: 'blur' }],
  protocol: [{ required: true, message: '请选择采集协议', trigger: 'change' }]
}
const configPlaceholder = computed(() => {
  switch (dsForm.protocol) {
    case 'JDBC': return '{"url":"jdbc:mysql://10.0.0.8:3306/audit","driver":"com.mysql.cj.jdbc.Driver","user":"reader","password":"***","query":"SELECT * FROM t_log","watermarkColumn":"id","intervalSec":30}'
    case 'KAFKA': return '{"bootstrapServers":"10.0.0.9:9092","topic":"app-logs","groupId":"audit-collect","intervalSec":10}'
    case 'FTP': case 'SFTP': return '{"remoteDir":"/var/log/app","filePattern":".*\\\\.log$","deleteAfterRead":true,"intervalSec":60}'
    case 'WMI': return '{"className":"Win32_NTLogEvent","filter":"Logfile=\'Security\'","sinceMinutes":5,"intervalSec":30}'
    case 'SNMP_TRAP': return '{"port":1162,"community":"public"}'
    case 'HTTP': return '{"tokenHint":"保存后点击“令牌”生成 X-Ingest-Token"}'
    default: return '协议参数（JSON），可留空使用默认值'
  }
})

async function loadDs() {
  dsLoading.value = true
  try {
    const params = { page: dsPage.value, size: dsSize.value }
    if (dsQuery.keyword) params.keyword = dsQuery.keyword
    if (dsQuery.protocol) params.protocol = dsQuery.protocol
    if (dsQuery.enabled !== '' && dsQuery.enabled !== null) params.enabled = dsQuery.enabled
    const res = await collectorApi.datasources.page(params)
    const data = res?.data || {}
    dsList.value = data.list || []
    dsTotal.value = Number(data.total || 0)
  } catch (e) {
    dsList.value = []
    dsTotal.value = 0
  } finally {
    dsLoading.value = false
  }
}
function searchDs() {
  if (dsPage.value !== 1) dsPage.value = 1
  else loadDs()
}
function openAddDs() {
  dsIsEdit.value = false
  Object.assign(dsForm, emptyDs)
  dsDialog.value = true
}
function editDs(row) {
  dsIsEdit.value = true
  Object.assign(dsForm, {
    id: row.id, sourceName: row.sourceName, protocol: row.protocol,
    assetCategory: row.assetCategory || '', vendor: row.vendor || '', product: row.product || '',
    model: row.model || '', host: row.host || '', port: row.port ?? null,
    configJson: row.configJson || '', enabled: row.enabled ?? 1, remark: row.remark || ''
  })
  dsDialog.value = true
}
function saveDs() {
  dsFormRef.value.validate(async valid => {
    if (!valid) return
    try {
      await collectorApi.datasources.save({ ...dsForm })
      dsDialog.value = false
      ElMessage.success('保存成功')
      loadDs()
    } catch (e) { /* 拦截器已提示 */ }
  })
}
async function toggleDs(row) {
  try {
    if (row.enabled === 1) await collectorApi.datasources.stop(row.id)
    else await collectorApi.datasources.start(row.id)
    ElMessage.success('操作成功')
    loadDs()
  } catch (e) { loadDs() }
}
async function startDs(row) {
  try {
    await collectorApi.datasources.start(row.id)
    ElMessage.success('采集通道已启动')
    loadDs()
  } catch (e) { /* ignore */ }
}
async function reloadAll() {
  try {
    const res = await collectorApi.datasources.reload()
    ElMessage.success(`已重新加载 ${res?.data?.started ?? 0} 个采集通道`)
    loadDs()
  } catch (e) { /* ignore */ }
}
function deleteDs(row) {
  ElMessageBox.confirm(`确认删除数据源「${row.sourceName}」？`, '提示', { type: 'warning' }).then(async () => {
    try {
      await collectorApi.datasources.remove(row.id)
      ElMessage.success('删除成功')
      loadDs()
    } catch (e) { /* ignore */ }
  }).catch(() => {})
}
const tokenDialog = ref(false), tokenValue = ref(''), tokenDatasource = ref('')
async function rotateDsToken(row) {
  try {
    await ElMessageBox.confirm('重新生成后旧令牌立即失效，确认继续？', '生成接入令牌', { type: 'warning' })
    const res = await collectorApi.datasources.token(row.id)
    tokenValue.value = res?.data?.token || ''
    tokenDatasource.value = row.sourceName
    tokenDialog.value = true
  } catch (e) { /* 取消或失败 */ }
}
async function copyToken() {
  try {
    await navigator.clipboard.writeText(tokenValue.value)
    ElMessage.success('已复制')
  } catch (e) {
    ElMessage.warning('复制失败，请手动选择复制')
  }
}

// ---------- 采集规则 ----------
const ruleQuery = reactive({ keyword: '' })
const rulePage = ref(1), ruleSize = ref(20), ruleTotal = ref(0)
const ruleList = ref([]), ruleLoading = ref(false)
const ruleDialog = ref(false), ruleIsEdit = ref(false), ruleFormRef = ref()
const products = ref([]), accounts = ref([])
const emptyRule = {
  id: null, ruleName: '', cloudAccountId: null, provider: '', productCode: '',
  scopeType: 'ALL', instanceIds: '', attributeFilter: '', regionScope: 'ALL',
  autoCreate: 1, protocol: 'CLOUD_LOG', intervalSec: 300, enabled: 1
}
const ruleForm = reactive({ ...emptyRule })
const ruleRules = {
  ruleName: [{ required: true, message: '请输入规则名称', trigger: 'blur' }],
  cloudAccountId: [{ required: true, message: '请选择云账号', trigger: 'change' }],
  productCode: [{ required: true, message: '请选择云产品', trigger: 'change' }]
}
function scopeLabel(s) {
  return { ALL: '全部资源', INSTANCE_FILTER: '实例过滤', ATTRIBUTE_FILTER: '属性过滤' }[s] || s
}
function scopeTagType(s) {
  return { ALL: 'success', INSTANCE_FILTER: 'warning', ATTRIBUTE_FILTER: 'primary' }[s] || 'info'
}
async function loadRules() {
  ruleLoading.value = true
  try {
    const params = { page: rulePage.value, size: ruleSize.value }
    if (ruleQuery.keyword) params.keyword = ruleQuery.keyword
    const res = await collectorApi.rules.page(params)
    const data = res?.data || {}
    ruleList.value = data.list || []
    ruleTotal.value = Number(data.total || 0)
  } catch (e) {
    ruleList.value = []
    ruleTotal.value = 0
  } finally {
    ruleLoading.value = false
  }
}
function searchRules() {
  if (rulePage.value !== 1) rulePage.value = 1
  else loadRules()
}
async function loadRuleMeta() {
  try {
    const [p, a] = await Promise.all([collectorApi.rules.products(), collectorApi.cloud.accounts()])
    products.value = p?.data || []
    accounts.value = a?.data || []
  } catch (e) { /* ignore */ }
}
function openAddRule() {
  ruleIsEdit.value = false
  Object.assign(ruleForm, emptyRule)
  ruleDialog.value = true
}
function editRule(row) {
  ruleIsEdit.value = true
  Object.assign(ruleForm, {
    id: row.id, ruleName: row.ruleName, cloudAccountId: row.cloudAccountId, provider: row.provider,
    productCode: row.productCode, scopeType: row.scopeType || 'ALL',
    instanceIds: row.instanceIds || '', attributeFilter: row.attributeFilter || '',
    regionScope: row.regionScope || 'ALL', autoCreate: row.autoCreate ?? 1,
    protocol: row.protocol || 'CLOUD_LOG', intervalSec: row.intervalSec || 300, enabled: row.enabled ?? 1
  })
  ruleDialog.value = true
}
function onAccountChange(id) {
  const a = accounts.value.find(x => x.id === id)
  if (a) ruleForm.provider = a.provider
}
function saveRule() {
  ruleFormRef.value.validate(async valid => {
    if (!valid) return
    if (ruleForm.scopeType === 'INSTANCE_FILTER' && !ruleForm.instanceIds.trim()) {
      ElMessage.warning('实例过滤模式需填写实例 ID')
      return
    }
    if (ruleForm.scopeType === 'ATTRIBUTE_FILTER') {
      try {
        JSON.parse(ruleForm.attributeFilter)
      } catch (e) {
        ElMessage.warning('属性过滤条件必须是合法 JSON')
        return
      }
    }
    try {
      await collectorApi.rules.save({ ...ruleForm })
      ruleDialog.value = false
      ElMessage.success('规则已保存')
      loadRules()
    } catch (e) { /* ignore */ }
  })
}
function deleteRule(row) {
  ElMessageBox.confirm(`确认删除规则「${row.ruleName}」？`, '提示', { type: 'warning' }).then(async () => {
    try {
      await collectorApi.rules.remove(row.id)
      ElMessage.success('删除成功')
      loadRules()
    } catch (e) { /* ignore */ }
  }).catch(() => {})
}
async function runRule(row) {
  try {
    const res = await collectorApi.rules.run(row.id)
    const d = res?.data || {}
    ElMessageBox.alert(
      `发现资源：${d.discovered ?? 0}，命中规则：${d.matched ?? 0}，新建数据源：${d.created ?? 0}，排除：${d.excluded ?? 0}。${d.message || ''}`,
      '执行结果', { type: 'success' }
    )
    loadRules()
  } catch (e) { /* 拦截器已提示 */ }
}

// ---------- 云账号 ----------
const cloudList = ref([]), cloudLoading = ref(false), providers = ref([])
const cloudDialog = ref(false), cloudIsEdit = ref(false), cloudFormRef = ref()
const emptyCloud = {
  id: null, accountName: '', provider: 'ALIYUN', accountId: '', accessKeyId: '',
  accessKeySecret: '', roleArn: '', regionScope: 'ALL', endpoint: '', enabled: 1
}
const cloudForm = reactive({ ...emptyCloud })
const cloudRules = {
  accountName: [{ required: true, message: '请输入账号名称', trigger: 'blur' }],
  provider: [{ required: true, message: '请选择云厂商', trigger: 'change' }],
  accessKeyId: [{ required: true, message: '请输入 AccessKeyId', trigger: 'blur' }]
}
async function loadCloud() {
  cloudLoading.value = true
  try {
    const [a, p] = await Promise.all([collectorApi.cloud.accounts(), collectorApi.cloud.providers()])
    cloudList.value = a?.data || []
    providers.value = p?.data || []
  } catch (e) {
    cloudList.value = []
  } finally {
    cloudLoading.value = false
  }
}
function openAddCloud() {
  cloudIsEdit.value = false
  Object.assign(cloudForm, emptyCloud)
  cloudDialog.value = true
}
function editCloud(row) {
  cloudIsEdit.value = true
  Object.assign(cloudForm, {
    id: row.id, accountName: row.accountName, provider: row.provider,
    accountId: row.accountId || '', accessKeyId: row.accessKeyId || '',
    accessKeySecret: '', roleArn: row.roleArn || '', regionScope: row.regionScope || 'ALL',
    endpoint: row.endpoint || '', enabled: row.enabled ?? 1
  })
  cloudDialog.value = true
}
function onProviderChange() { /* 预留：不同厂商默认区域展示 */ }
function saveCloud() {
  cloudFormRef.value.validate(async valid => {
    if (!valid) return
    try {
      await collectorApi.cloud.saveAccount({ ...cloudForm })
      cloudDialog.value = false
      ElMessage.success('云账号已保存')
      loadCloud()
    } catch (e) { /* ignore */ }
  })
}
function deleteCloud(row) {
  ElMessageBox.confirm(`确认删除云账号「${row.accountName}」？`, '提示', { type: 'warning' }).then(async () => {
    try {
      await collectorApi.cloud.removeAccount(row.id)
      ElMessage.success('删除成功')
      loadCloud()
    } catch (e) { /* ignore */ }
  }).catch(() => {})
}

// ---------- Agent ----------
const agentQuery = reactive({ keyword: '', status: '' })
const agentPage = ref(1), agentSize = ref(20), agentTotal = ref(0)
const agentList = ref([]), agentLoading = ref(false)
async function loadAgents() {
  agentLoading.value = true
  try {
    const params = { page: agentPage.value, size: agentSize.value }
    if (agentQuery.keyword) params.keyword = agentQuery.keyword
    if (agentQuery.status !== '' && agentQuery.status !== null) params.status = agentQuery.status
    const res = await collectorApi.agents.page(params)
    const data = res?.data || {}
    agentList.value = data.list || []
    agentTotal.value = Number(data.total || 0)
  } catch (e) {
    agentList.value = []
    agentTotal.value = 0
  } finally {
    agentLoading.value = false
  }
}
function searchAgents() {
  if (agentPage.value !== 1) agentPage.value = 1
  else loadAgents()
}
async function resetAgentToken(row) {
  try {
    await ElMessageBox.confirm('重置后 Agent 需更新本地令牌，确认继续？', '重置令牌', { type: 'warning' })
    const res = await collectorApi.agents.resetToken(row.id)
    tokenValue.value = res?.data?.token || ''
    tokenDatasource.value = `Agent：${row.agentName || row.agentId}`
    tokenDialog.value = true
  } catch (e) { /* 取消或失败 */ }
}
function deleteAgent(row) {
  ElMessageBox.confirm(`确认删除 Agent「${row.agentName || row.agentId}」？`, '提示', { type: 'warning' }).then(async () => {
    try {
      await collectorApi.agents.remove(row.id)
      ElMessage.success('删除成功')
      loadAgents()
    } catch (e) { /* ignore */ }
  }).catch(() => {})
}

// ---------- Tab 懒加载 ----------
function onTabChange(name) {
  if (name === 'rule') { loadRules(); loadRuleMeta() }
  else if (name === 'cloud') loadCloud()
  else if (name === 'agent') loadAgents()
}

onMounted(() => {
  loadMeta()
  loadDs()
})
</script>

<style scoped>
.collector-tabs :deep(.el-tabs__header) { margin-bottom: 16px; }
.stat-row { margin-bottom: 16px; }
.pagination { display: flex; justify-content: flex-end; margin-top: 16px; }
.tip-alert { margin-bottom: 16px; }
.hint-text { margin-left: 14px; color: #909399; font-size: 12px; }
.token-input { margin-top: 14px; }
.token-hint { margin-top: 10px; color: #909399; font-size: 12px; }
.rule-enabled-switch { margin-left: 18px; }
.api-hint {
  background: #0d1b3a;
  color: #b0c4e8;
  border-radius: 6px;
  padding: 12px 16px;
  margin-bottom: 16px;
  font-family: Consolas, Monaco, monospace;
  font-size: 12px;
  line-height: 1.9;
  overflow-x: auto;
}
.api-line { white-space: nowrap; }
</style>
