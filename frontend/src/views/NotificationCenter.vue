<template>
  <div class="page-container">
    <div class="search-bar">
      <el-form :inline="true">
        <el-form-item>
          <el-badge :value="summary.unread" :hidden="!summary.unread">
            <el-tag effect="plain">未读消息 {{ summary.unread }}</el-tag>
          </el-badge>
          <el-tag type="info" effect="plain" style="margin-left:8px">渠道 {{ summary.channels }} 个</el-tag>
          <el-tag type="success" effect="plain">策略 {{ summary.policies }} 条</el-tag>
          <el-button icon="Delete" style="margin-left:12px" @click="readAll">全部已读</el-button>
        </el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="activeTab" class="table-card">
      <!-- 消息中心 -->
      <el-tab-pane :label="`消息中心（${summary.unread} 未读）`" name="messages">
        <el-form :inline="true" class="tab-filter">
          <el-form-item label="状态">
            <el-select v-model="mQuery.status" placeholder="全部" clearable style="width:120px" @change="loadMessages">
              <el-option label="未读" :value="0" />
              <el-option label="已读" :value="1" />
            </el-select>
          </el-form-item>
          <el-form-item label="最低等级">
            <el-select v-model="mQuery.minLevel" placeholder="全部" clearable style="width:130px" @change="loadMessages">
              <el-option v-for="l in [3,4,5]" :key="l" :label="'等级 ' + l" :value="l" />
            </el-select>
          </el-form-item>
          <el-form-item>
            <el-button icon="Refresh" @click="loadMessages">刷新</el-button>
          </el-form-item>
        </el-form>
        <el-table :data="messages" border stripe size="small" style="width:100%" v-loading="mLoading"
                  :row-class-name="rowClass">
          <el-table-column prop="title" label="消息标题" min-width="220" show-overflow-tooltip>
            <template #default="{ row }">
              <span v-if="row.status === 0" class="unread-dot" />
              <b :class="{ 'msg-unread': row.status === 0 }">{{ row.title }}</b>
            </template>
          </el-table-column>
          <el-table-column prop="level" label="等级" width="90" align="center">
            <template #default="{ row }">
              <el-tag :class="'tag-level-' + row.level" size="small" effect="dark">{{ levelText(row.level) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="alertType" label="类型" width="110" show-overflow-tooltip />
          <el-table-column prop="sourceIp" label="源IP" width="130" show-overflow-tooltip />
          <el-table-column prop="userName" label="账号" width="100" show-overflow-tooltip />
          <el-table-column prop="channelType" label="渠道" width="90" align="center">
            <template #default="{ row }">{{ channelText(row.channelType) }}</template>
          </el-table-column>
          <el-table-column prop="recipient" label="接收人" width="140" show-overflow-tooltip />
          <el-table-column prop="createTime" label="时间" width="160" show-overflow-tooltip />
          <el-table-column label="操作" width="80" fixed="right">
            <template #default="{ row }">
              <el-button v-if="row.status === 0" link type="primary" size="small" @click="markRead(row)">已读</el-button>
            </template>
          </el-table-column>
        </el-table>
        <div class="pagination">
          <el-pagination v-model:current-page="mPage" v-model:page-size="mSize" :total="mTotal"
            :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
            @current-change="loadMessages" @size-change="loadMessages" />
        </div>
      </el-tab-pane>

      <!-- 通知渠道 -->
      <el-tab-pane label="通知渠道" name="channels">
        <el-table :data="channels" border stripe size="small" style="width:100%">
          <el-table-column prop="channelName" label="渠道名称" width="160" />
          <el-table-column prop="channelType" label="类型" width="100" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="channelTag(row.channelType)" effect="dark">{{ channelText(row.channelType) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="configJson" label="渠道配置" min-width="260" show-overflow-tooltip />
          <el-table-column prop="remark" label="备注" min-width="160" show-overflow-tooltip />
          <el-table-column prop="enabled" label="状态" width="90" align="center">
            <template #default="{ row }">
              <el-switch :model-value="row.enabled === 1" @change="v => toggleChannel(row, v)" />
            </template>
          </el-table-column>
          <el-table-column label="操作" width="150" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="testChannel(row)">测试</el-button>
              <el-button link type="info" size="small" @click="editChannel(row)">配置</el-button>
            </template>
          </el-table-column>
        </el-table>
        <div class="form-hint">配置示例：邮件 {"host":"smtp.xxx.com","port":465,"username":"...","password":"...","from":"audit@xxx.com","tls":true}；
          短信 {"gatewayUrl":"https://sms.api/send","accessKey":"...","templateId":"..."}；Webhook {"url":"https://...","secret":"可选HMAC密钥"}</div>
      </el-tab-pane>

      <!-- 告警策略 -->
      <el-tab-pane label="告警策略" name="policies">
        <el-table :data="policies" border stripe size="small" style="width:100%">
          <el-table-column prop="policyName" label="策略名称" width="180" />
          <el-table-column prop="minLevel" label="最低等级" width="100" align="center">
            <template #default="{ row }">
              <el-tag :class="'tag-level-' + row.minLevel" size="small" effect="dark">{{ levelText(row.minLevel) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="alertType" label="事件类型" width="150" show-overflow-tooltip>
            <template #default="{ row }">{{ row.alertType || '全部类型' }}</template>
          </el-table-column>
          <el-table-column prop="channelTypes" label="推送渠道" width="190" show-overflow-tooltip>
            <template #default="{ row }">{{ row.channelTypes || '全部启用渠道' }}</template>
          </el-table-column>
          <el-table-column prop="recipients" label="接收人" min-width="200" show-overflow-tooltip />
          <el-table-column prop="enabled" label="状态" width="90" align="center">
            <template #default="{ row }">
              <el-switch :model-value="row.enabled === 1" @change="v => togglePolicy(row, v)" />
            </template>
          </el-table-column>
        </el-table>
        <div class="form-hint">告警等级 ≥ 最低等级且事件类型匹配时，按策略向所选渠道推送；站内消息始终写入消息中心作为兜底留痕。</div>
      </el-tab-pane>
    </el-tabs>

    <el-dialog v-model="channelDialog" title="配置通知渠道" width="600px">
      <el-form :model="channelForm" label-width="100px">
        <el-form-item label="渠道名称"><el-input v-model="channelForm.channelName" /></el-form-item>
        <el-form-item label="渠道类型">
          <el-select v-model="channelForm.channelType" style="width:100%" :disabled="!!channelForm.id">
            <el-option label="站内消息" value="MESSAGE" />
            <el-option label="邮件" value="EMAIL" />
            <el-option label="短信" value="SMS" />
            <el-option label="Webhook" value="WEBHOOK" />
          </el-select>
        </el-form-item>
        <el-form-item label="配置JSON">
          <el-input v-model="channelForm.configJson" type="textarea" :rows="6" placeholder='{"host":"smtp.xxx.com"}' />
        </el-form-item>
        <el-form-item label="备注"><el-input v-model="channelForm.remark" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="channelDialog = false">取消</el-button>
        <el-button type="primary" @click="saveChannel">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { notificationApi } from '@/api'

const activeTab = ref('messages')
const summary = ref({ unread: 0, channels: 0, policies: 0, messages: 0 })
const mQuery = reactive({ status: null, minLevel: null })
const messages = ref([])
const mTotal = ref(0)
const mPage = ref(1)
const mSize = ref(20)
const mLoading = ref(false)
const channels = ref([])
const policies = ref([])
const channelDialog = ref(false)
const channelForm = reactive({ id: null, channelName: '', channelType: 'EMAIL', configJson: '', remark: '' })

const levelText = (l) => ({ 5: '严重', 4: '高危', 3: '中危', 2: '低危', 1: '提示' }[l] || l)
const channelText = (t) => ({ MESSAGE: '站内消息', EMAIL: '邮件', SMS: '短信', WEBHOOK: 'Webhook' }[t] || t)
const channelTag = (t) => ({ MESSAGE: 'info', EMAIL: 'primary', SMS: 'warning', WEBHOOK: 'success' }[t] || 'info')
const rowClass = ({ row }) => row.status === 0 ? 'unread-row' : ''

async function loadSummary() {
  const { data } = await notificationApi.summary()
  if (data?.code === 200) summary.value = data.data
}
async function loadMessages() {
  mLoading.value = true
  try {
    const { data } = await notificationApi.messages({ ...mQuery, page: mPage.value, size: mSize.value })
    if (data?.code === 200) { messages.value = data.data.list; mTotal.value = data.data.total }
  } finally { mLoading.value = false }
}
async function loadConfig() {
  const [c, p] = await Promise.all([notificationApi.channels(), notificationApi.policies()])
  if (c.data?.code === 200) channels.value = c.data.data
  if (p.data?.code === 200) policies.value = p.data.data
}
async function markRead(row) {
  const { data } = await notificationApi.markRead(row.id)
  if (data?.code === 200) { row.status = 1; loadSummary() }
}
async function readAll() {
  const { data } = await notificationApi.readAll()
  if (data?.code === 200) { ElMessage.success(`已标记 ${data.data} 条为已读`); loadMessages(); loadSummary() }
}
async function toggleChannel(row, v) {
  const { data } = await notificationApi.toggleChannel(row.id, v ? 1 : 0)
  if (data?.code === 200) row.enabled = v ? 1 : 0
  else ElMessage.error(data?.msg || '操作失败')
}
async function togglePolicy(row, v) {
  const { data } = await notificationApi.togglePolicy(row.id, v ? 1 : 0)
  if (data?.code === 200) row.enabled = v ? 1 : 0
  else ElMessage.error(data?.msg || '操作失败')
}
async function testChannel(row) {
  const { data } = await notificationApi.testChannel(row.id)
  ElMessage[data?.code === 200 ? 'success' : 'error'](data?.data || data?.msg || '测试完成')
}
function editChannel(row) {
  Object.assign(channelForm, { id: row.id, channelName: row.channelName, channelType: row.channelType,
    configJson: row.configJson || '', remark: row.remark || '' })
  channelDialog.value = true
}
async function saveChannel() {
  const { data } = await notificationApi.saveChannel({ ...channelForm })
  if (data?.code === 200) { ElMessage.success('渠道已保存'); channelDialog.value = false; loadConfig(); loadSummary() }
  else ElMessage.error(data?.msg || '保存失败')
}
onMounted(() => { loadSummary(); loadMessages(); loadConfig() })
</script>

<style scoped>
.tab-filter { margin-bottom: 8px; }
.unread-dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; background: #f56c6c; margin-right: 6px; }
.msg-unread { color: var(--el-color-primary); }
.form-hint { margin-top: 12px; font-size: 12px; color: var(--el-text-color-secondary); line-height: 1.7; }
:deep(.unread-row) { --el-table-tr-bg-color: var(--el-color-primary-light-9); }
</style>
