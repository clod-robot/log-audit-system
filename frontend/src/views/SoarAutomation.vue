<template>
  <div class="page-container">
    <div class="search-bar">
      <el-tag effect="plain">近 {{ summary.days || 30 }} 天执行 {{ summary.total ?? 0 }} 次</el-tag>
      <el-tag type="warning" effect="plain" style="margin-left:8px">进行中 {{ summary.active ?? 0 }}</el-tag>
      <el-tag type="danger" effect="plain" style="margin-left:8px">待审批 {{ summary.pendingApprovals ?? 0 }}</el-tag>
      <el-tag type="success" effect="plain" style="margin-left:8px">成功率 {{ summary.successRate ?? 0 }}%</el-tag>
      <el-tag effect="plain" style="margin-left:8px">剧本 {{ summary.playbooks ?? 0 }} 个（启用 {{ summary.enabledPlaybooks ?? 0 }}）</el-tag>
      <el-button icon="Refresh" size="small" style="margin-left:auto" @click="refreshAll">刷新</el-button>
    </div>

    <el-tabs v-model="activeTab" class="table-card" @tab-change="onTabChange">
      <!-- ==================== 剧本编排 ==================== -->
      <el-tab-pane label="剧本编排" name="playbooks">
        <div class="tab-toolbar">
          <div class="form-hint" style="margin-top:0">
            Playbook 为有向无环图：条件 / 动作 / 人工审批 / 等待 / 并行 / 子流程；高危动作（封禁 IP、禁用账号、隔离主机）真实执行前必须人工审批，演练模式只记录轨迹不发起外部调用。
          </div>
          <el-button v-if="canWrite" type="primary" icon="Plus" @click="openPlaybook(null)">新建剧本</el-button>
        </div>
        <el-table :data="playbooks" border stripe size="small" style="width:100%" v-loading="pbLoading">
          <el-table-column prop="playbookCode" label="剧本编码" width="150" show-overflow-tooltip />
          <el-table-column prop="name" label="剧本名称" min-width="150" show-overflow-tooltip />
          <el-table-column label="自动触发条件" width="170" show-overflow-tooltip>
            <template #default="{ row }">
              <template v-if="row.autoExecute === 1">
                {{ row.triggerMinLevel ? ('等级≥' + levelText(row.triggerMinLevel)) : '不限等级' }}
                <span v-if="row.triggerAlertType"> · {{ row.triggerAlertType }}</span>
              </template>
              <el-tag v-else type="info" size="small">仅手动</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="dryRun" label="演练" width="70" align="center">
            <template #default="{ row }">
              <el-tag :type="row.dryRun === 1 ? 'warning' : 'info'" size="small">{{ row.dryRun === 1 ? '是' : '否' }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="enabled" label="启用" width="80" align="center">
            <template #default="{ row }">
              <el-switch :model-value="row.enabled === 1" :disabled="!canWrite" @change="v => togglePlaybook(row, v)" />
            </template>
          </el-table-column>
          <el-table-column prop="version" label="版本" width="60" align="center" />
          <el-table-column prop="timeoutSeconds" label="超时(s)" width="80" align="center" />
          <el-table-column prop="updateTime" label="更新时间" width="160" show-overflow-tooltip />
          <el-table-column v-if="canWrite" label="操作" width="200" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="openRun(row)">运行</el-button>
              <el-button link type="warning" size="small" @click="runDryQuick(row)">演练</el-button>
              <el-button link type="info" size="small" @click="openPlaybook(row)">编辑</el-button>
              <el-button link type="danger" size="small" @click="removePlaybook(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <!-- ==================== 执行记录 ==================== -->
      <el-tab-pane label="执行记录" name="executions">
        <el-form :inline="true" class="tab-filter">
          <el-form-item label="状态">
            <el-select v-model="eQuery.status" placeholder="全部" clearable style="width:130px" @change="reloadExecutions">
              <el-option v-for="s in EXEC_STATUSES" :key="s" :label="execStatusText(s)" :value="s" />
            </el-select>
          </el-form-item>
          <el-form-item label="剧本编码">
            <el-input v-model="eQuery.playbookCode" placeholder="如 pb-login-brute" clearable style="width:160px" @keyup.enter="reloadExecutions" />
          </el-form-item>
          <el-form-item label="演练">
            <el-select v-model="eQuery.dryRun" placeholder="全部" clearable style="width:90px" @change="reloadExecutions">
              <el-option label="是" :value="1" />
              <el-option label="否" :value="0" />
            </el-select>
          </el-form-item>
          <el-form-item label="告警ID">
            <el-input v-model="eQuery.alertId" placeholder="告警ID" clearable style="width:130px" @keyup.enter="reloadExecutions" />
          </el-form-item>
          <el-form-item>
            <el-button icon="Search" @click="reloadExecutions">查询</el-button>
            <el-button icon="Download" @click="exportExecutions">导出 CSV</el-button>
            <el-button v-if="canWrite" icon="Delete" @click="cleanupExecutions">清理过期</el-button>
          </el-form-item>
        </el-form>
        <el-table :data="executions" border stripe size="small" style="width:100%" v-loading="eLoading">
          <el-table-column prop="id" label="执行ID" width="150" show-overflow-tooltip />
          <el-table-column label="剧本" min-width="160" show-overflow-tooltip>
            <template #default="{ row }">{{ row.playbookName || row.playbookCode }}</template>
          </el-table-column>
          <el-table-column prop="alertId" label="告警ID" width="110" show-overflow-tooltip />
          <el-table-column prop="triggerType" label="触发" width="80" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="row.triggerType === 'AUTO' ? 'warning' : (row.triggerType === 'SUBPB' ? 'info' : 'primary')" effect="plain">
                {{ triggerText(row.triggerType) }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="status" label="状态" width="100" align="center">
            <template #default="{ row }">
              <el-tag :type="execStatusTag(row.status)" size="small">{{ execStatusText(row.status) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="dryRun" label="演练" width="70" align="center">
            <template #default="{ row }">
              <el-tag v-if="row.dryRun === 1" type="warning" size="small">演练</el-tag>
              <span v-else>-</span>
            </template>
          </el-table-column>
          <el-table-column prop="operator" label="触发人" width="100" show-overflow-tooltip />
          <el-table-column prop="durationMs" label="耗时(ms)" width="90" align="center" />
          <el-table-column prop="startedAt" label="开始时间" width="160" show-overflow-tooltip />
          <el-table-column label="操作" width="140" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="openTrace(row)">执行轨迹</el-button>
              <el-button v-if="canWrite && !isTerminal(row.status)" link type="danger" size="small" @click="cancelExecution(row)">取消</el-button>
            </template>
          </el-table-column>
        </el-table>
        <div class="pagination">
          <el-pagination v-model:current-page="ePage" v-model:page-size="eSize" :total="eTotal"
            :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
            @current-change="loadExecutions" @size-change="reloadExecutions" />
        </div>
      </el-tab-pane>

      <!-- ==================== 人工审批 ==================== -->
      <el-tab-pane label="人工审批" name="approvals">
        <el-form :inline="true" class="tab-filter">
          <el-form-item label="审批状态">
            <el-select v-model="aQuery.status" placeholder="全部" clearable style="width:130px" @change="reloadApprovals">
              <el-option v-for="s in APPROVAL_STATUSES" :key="s" :label="approvalStatusText(s)" :value="s" />
            </el-select>
          </el-form-item>
          <el-form-item label="执行ID">
            <el-input v-model="aQuery.executionId" placeholder="执行ID" clearable style="width:160px" @keyup.enter="reloadApprovals" />
          </el-form-item>
          <el-form-item>
            <el-button icon="Search" @click="reloadApprovals">查询</el-button>
            <el-button icon="Download" @click="exportApprovals">导出 CSV</el-button>
          </el-form-item>
        </el-form>
        <el-table :data="approvals" border stripe size="small" style="width:100%" v-loading="aLoading">
          <el-table-column prop="id" label="审批ID" width="150" show-overflow-tooltip />
          <el-table-column prop="executionId" label="执行ID" width="150" show-overflow-tooltip />
          <el-table-column prop="playbookCode" label="剧本编码" width="140" show-overflow-tooltip />
          <el-table-column prop="nodeKey" label="节点" width="100" show-overflow-tooltip />
          <el-table-column prop="actionName" label="动作" min-width="140" show-overflow-tooltip />
          <el-table-column prop="target" label="操作对象" min-width="130" show-overflow-tooltip />
          <el-table-column prop="riskLevel" label="风险" width="80" align="center">
            <template #default="{ row }">
              <el-tag :type="riskTag(row.riskLevel)" size="small" effect="dark">{{ riskText(row.riskLevel) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="status" label="状态" width="90" align="center">
            <template #default="{ row }">
              <el-tag :type="approvalStatusTag(row.status)" size="small">{{ approvalStatusText(row.status) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="requestedBy" label="申请人" width="90" show-overflow-tooltip />
          <el-table-column prop="createTime" label="申请时间" width="160" show-overflow-tooltip />
          <el-table-column prop="decidedBy" label="审批人" width="90" show-overflow-tooltip />
          <el-table-column prop="decideRemark" label="审批意见" min-width="140" show-overflow-tooltip />
          <el-table-column v-if="canWrite" label="操作" width="120" fixed="right">
            <template #default="{ row }">
              <template v-if="row.status === 'PENDING'">
                <el-button link type="success" size="small" @click="decide(row, true)">通过</el-button>
                <el-button link type="danger" size="small" @click="decide(row, false)">驳回</el-button>
              </template>
              <span v-else class="muted">已处理</span>
            </template>
          </el-table-column>
        </el-table>
        <div class="pagination">
          <el-pagination v-model:current-page="aPage" v-model:page-size="aSize" :total="aTotal"
            :page-sizes="[20,50,100]" layout="total, sizes, prev, pager, next, jumper"
            @current-change="loadApprovals" @size-change="reloadApprovals" />
        </div>
      </el-tab-pane>

      <!-- ==================== 动作目录 ==================== -->
      <el-tab-pane label="动作目录" name="actions">
        <div class="tab-toolbar">
          <div class="form-hint" style="margin-top:0">
            所有动作的出站调用均经 SSRF 安全客户端（仅 http/https、禁止重定向、内网地址默认拒绝），需将目标域名加入出站白名单。
          </div>
          <el-button v-if="canWrite" type="primary" icon="Plus" @click="openAction(null)">新建动作</el-button>
        </div>
        <el-table :data="actions" border stripe size="small" style="width:100%" v-loading="actLoading">
          <el-table-column prop="actionName" label="动作名称" width="160" show-overflow-tooltip />
          <el-table-column prop="actionType" label="类型" width="130" align="center">
            <template #default="{ row }"><el-tag size="small" effect="plain">{{ actionTypeText(row.actionType) }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="riskLevel" label="风险" width="80" align="center">
            <template #default="{ row }">
              <el-tag :type="riskTag(row.riskLevel)" size="small" effect="dark">{{ riskText(row.riskLevel) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="targetType" label="目标设备" width="100" align="center">
            <template #default="{ row }">{{ targetText(row.targetType) }}</template>
          </el-table-column>
          <el-table-column prop="url" label="API 地址" min-width="200" show-overflow-tooltip>
            <template #default="{ row }">{{ row.url || '-' }}</template>
          </el-table-column>
          <el-table-column prop="method" label="方法" width="70" align="center" />
          <el-table-column prop="timeoutMs" label="超时(ms)" width="90" align="center" />
          <el-table-column prop="enabled" label="状态" width="80" align="center">
            <template #default="{ row }">
              <el-switch :model-value="row.enabled === 1" :disabled="!canWrite" @change="v => toggleAction(row, v)" />
            </template>
          </el-table-column>
          <el-table-column v-if="canWrite" label="操作" width="130" fixed="right">
            <template #default="{ row }">
              <el-button link type="info" size="small" @click="openAction(row)">编辑</el-button>
              <el-button link type="danger" size="small" @click="removeAction(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>

    <!-- ==================== 剧本新建/编辑 ==================== -->
    <el-dialog v-model="pbDialog" :title="pbForm.id ? '编辑剧本' : '新建剧本'" width="820px" top="6vh">
      <el-form :model="pbForm" label-width="110px">
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12">
            <el-form-item label="剧本编码" required>
              <el-input v-model="pbForm.playbookCode" :disabled="!!pbForm.id"
                        placeholder="字母开头，字母/数字/_/-，2-64 位" />
            </el-form-item>
          </el-col>
          <el-col :xs="24" :sm="12">
            <el-form-item label="剧本名称" required>
              <el-input v-model="pbForm.name" maxlength="128" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="说明">
          <el-input v-model="pbForm.description" maxlength="500" />
        </el-form-item>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="8">
            <el-form-item label="最低告警等级">
              <el-select v-model="pbForm.triggerMinLevel" clearable placeholder="不限" style="width:100%">
                <el-option v-for="l in [1,2,3,4,5]" :key="l" :label="levelText(l)" :value="l" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :xs="24" :sm="8">
            <el-form-item label="触发事件类型">
              <el-input v-model="pbForm.triggerAlertType" placeholder="留空=全部，逗号分隔" />
            </el-form-item>
          </el-col>
          <el-col :xs="24" :sm="8">
            <el-form-item label="执行超时(s)">
              <el-input-number v-model="pbForm.timeoutSeconds" :min="0" :max="86400" style="width:100%" />
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :xs="12" :sm="6">
            <el-form-item label="自动触发">
              <el-switch v-model="pbForm.autoExecute" :active-value="1" :inactive-value="0" />
            </el-form-item>
          </el-col>
          <el-col :xs="12" :sm="6">
            <el-form-item label="默认演练">
              <el-switch v-model="pbForm.dryRun" :active-value="1" :inactive-value="0" />
            </el-form-item>
          </el-col>
          <el-col :xs="12" :sm="6">
            <el-form-item label="启用">
              <el-switch v-model="pbForm.enabled" :active-value="1" :inactive-value="0" />
            </el-form-item>
          </el-col>
          <el-col :xs="24" :sm="6">
            <el-form-item label-width="60px">
              <el-button size="small" @click="pbForm.graphJson = GRAPH_TEMPLATE">插入模板</el-button>
              <el-button size="small" @click="formatGraph">格式化</el-button>
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="DAG 定义(JSON)" required>
          <el-input v-model="pbForm.graphJson" type="textarea" :rows="16" class="mono"
                    placeholder='{"start":"...","nodes":[...]}' />
          <div class="form-hint">
            节点类型：CONDITION（branches[].expr/next + next 兜底）、ACTION（config.actionId 或内联 actionType）、APPROVAL（人工审批）、WAIT（config.seconds）、PARALLEL（branches 分支并行）、SUBPLAYBOOK（config.playbookCode）。
            可选 retry{max,intervalSeconds}、timeoutSeconds、compensate（失败/回滚时执行的补偿动作）、nextOnFailure（失败分支）。
          </div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="pbDialog = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="savePlaybook">保存（校验 DAG）</el-button>
      </template>
    </el-dialog>

    <!-- ==================== 手动运行 ==================== -->
    <el-dialog v-model="runDialog" title="手动运行剧本" width="460px">
      <el-form :model="runForm" label-width="100px">
        <el-form-item label="剧本">
          <span>{{ runForm.playbookName }}（{{ runForm.playbookCode }}）</span>
        </el-form-item>
        <el-form-item label="触发告警ID" required>
          <el-input v-model="runForm.alertId" placeholder="输入已存在的告警 ID" />
        </el-form-item>
        <el-form-item label="执行模式">
          <el-radio-group v-model="runForm.mode">
            <el-radio label="default">按剧本配置</el-radio>
            <el-radio label="dry">演练（不发起外部调用）</el-radio>
            <el-radio label="real">真实执行</el-radio>
          </el-radio-group>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="runDialog = false">取消</el-button>
        <el-button type="primary" :loading="running" @click="submitRun">开始运行</el-button>
      </template>
    </el-dialog>

    <!-- ==================== 执行轨迹抽屉 ==================== -->
    <el-drawer v-model="traceDrawer" title="执行轨迹" size="62%">
      <template v-if="trace">
        <el-descriptions :column="2" border size="small" v-loading="traceLoading">
          <el-descriptions-item label="执行ID">{{ trace.execution?.id }}</el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag :type="execStatusTag(trace.execution?.status)" size="small">{{ execStatusText(trace.execution?.status) }}</el-tag>
            <el-tag v-if="trace.execution?.dryRun === 1" type="warning" size="small" style="margin-left:6px">演练</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="剧本">{{ trace.execution?.playbookName }}（{{ trace.execution?.playbookCode }}）</el-descriptions-item>
          <el-descriptions-item label="触发">
            {{ triggerText(trace.execution?.triggerType) }} · {{ trace.execution?.operator }}
            <span v-if="trace.execution?.parentExecutionId" class="muted">（父执行 {{ trace.execution.parentExecutionId }}）</span>
          </el-descriptions-item>
          <el-descriptions-item label="告警ID">{{ trace.execution?.alertId }}</el-descriptions-item>
          <el-descriptions-item label="耗时">{{ trace.execution?.durationMs ?? '-' }} ms</el-descriptions-item>
          <el-descriptions-item label="开始时间">{{ trace.execution?.startedAt || '-' }}</el-descriptions-item>
          <el-descriptions-item label="结束时间">{{ trace.execution?.finishedAt || '-' }}</el-descriptions-item>
          <el-descriptions-item label="错误信息" :span="2">{{ trace.execution?.errorMsg || '-' }}</el-descriptions-item>
        </el-descriptions>

        <div class="drawer-section">
          <div class="section-title">
            节点轨迹（{{ trace.nodeRuns?.length || 0 }}）
            <el-button link type="primary" size="small" icon="Refresh" @click="reloadTrace">刷新</el-button>
          </div>
          <el-empty v-if="!trace.nodeRuns?.length" description="暂无节点记录" :image-size="60" />
          <el-table v-else :data="trace.nodeRuns" border stripe size="small" style="width:100%">
            <el-table-column type="expand">
              <template #default="{ row }">
                <div class="node-io">
                  <div class="raw-title">输入</div>
                  <pre class="raw-box">{{ pretty(row.inputJson) }}</pre>
                  <div class="raw-title">输出</div>
                  <pre class="raw-box">{{ pretty(row.outputJson) }}</pre>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="nodeKey" label="节点" width="140" show-overflow-tooltip />
            <el-table-column prop="nodeName" label="名称" min-width="140" show-overflow-tooltip />
            <el-table-column prop="nodeType" label="类型" width="110" align="center">
              <template #default="{ row }">
                <el-tag size="small" effect="plain" :type="row.nodeType === 'COMPENSATE' ? 'warning' : 'info'">{{ nodeTypeText(row.nodeType) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="status" label="状态" width="100" align="center">
              <template #default="{ row }">
                <el-tag :type="nodeStatusTag(row.status)" size="small">{{ nodeStatusText(row.status) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="attempt" label="尝试" width="60" align="center" />
            <el-table-column prop="durationMs" label="耗时(ms)" width="85" align="center" />
            <el-table-column label="时间" width="160" show-overflow-tooltip>
              <template #default="{ row }">{{ row.startedAt || row.createTime }}</template>
            </el-table-column>
            <el-table-column prop="errorMsg" label="错误/备注" min-width="160" show-overflow-tooltip />
          </el-table>
        </div>

        <div class="drawer-section" v-if="trace.approvals?.length">
          <div class="section-title">审批记录（{{ trace.approvals.length }}）</div>
          <el-table :data="trace.approvals" border stripe size="small" style="width:100%">
            <el-table-column prop="nodeKey" label="节点" width="100" />
            <el-table-column prop="actionName" label="动作" min-width="140" show-overflow-tooltip />
            <el-table-column prop="target" label="操作对象" min-width="120" show-overflow-tooltip />
            <el-table-column prop="riskLevel" label="风险" width="80" align="center">
              <template #default="{ row }">
                <el-tag :type="riskTag(row.riskLevel)" size="small" effect="dark">{{ riskText(row.riskLevel) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="status" label="状态" width="90" align="center">
              <template #default="{ row }">
                <el-tag :type="approvalStatusTag(row.status)" size="small">{{ approvalStatusText(row.status) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="requestedBy" label="申请人" width="90" />
            <el-table-column prop="decidedBy" label="审批人" width="90" />
            <el-table-column prop="decideRemark" label="意见" min-width="120" show-overflow-tooltip />
          </el-table>
        </div>
      </template>
    </el-drawer>

    <!-- ==================== 动作新建/编辑 ==================== -->
    <el-dialog v-model="actDialog" :title="actForm.id ? '编辑动作' : '新建动作'" width="740px" top="6vh">
      <el-form :model="actForm" label-width="110px">
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12">
            <el-form-item label="动作名称" required><el-input v-model="actForm.actionName" maxlength="128" /></el-form-item>
          </el-col>
          <el-col :xs="24" :sm="12">
            <el-form-item label="动作类型" required>
              <el-select v-model="actForm.actionType" style="width:100%">
                <el-option v-for="t in ACTION_TYPES" :key="t" :label="actionTypeText(t)" :value="t" />
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="8">
            <el-form-item label="风险级别">
              <el-select v-model="actForm.riskLevel" style="width:100%">
                <el-option label="低" value="LOW" />
                <el-option label="中" value="MEDIUM" />
                <el-option label="高（真实执行需审批）" value="HIGH" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :xs="24" :sm="8">
            <el-form-item label="目标设备">
              <el-select v-model="actForm.targetType" style="width:100%">
                <el-option label="防火墙" value="FIREWALL" />
                <el-option label="EDR" value="EDR" />
                <el-option label="Webhook" value="WEBHOOK" />
                <el-option label="其他" value="OTHER" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :xs="24" :sm="8">
            <el-form-item label="HTTP 方法">
              <el-select v-model="actForm.method" style="width:100%">
                <el-option label="POST" value="POST" /><el-option label="PUT" value="PUT" /><el-option label="PATCH" value="PATCH" />
              </el-select>
            </el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="API 地址">
          <el-input v-model="actForm.url" placeholder="https://firewall.example.com/api/block（NOTIFY/CREATE_TICKET 可留空）" />
        </el-form-item>
        <el-row :gutter="16">
          <el-col :xs="24" :sm="8">
            <el-form-item label="超时(ms)">
              <el-input-number v-model="actForm.timeoutMs" :min="100" :max="30000" style="width:100%" />
            </el-form-item>
          </el-col>
          <el-col :xs="24" :sm="16">
            <el-form-item label="Bearer 令牌"><el-input v-model="actForm.authToken" placeholder="可选" /></el-form-item>
          </el-col>
        </el-row>
        <el-form-item label="请求头 JSON"><el-input v-model="actForm.headersJson" type="textarea" :rows="2" placeholder='{"X-Tenant":"audit"}' /></el-form-item>
        <el-form-item label="请求体模板">
          <el-input v-model="actForm.bodyTemplate" type="textarea" :rows="3" class="mono"
                    placeholder='{"ip":"${sourceIp}","reason":"SOAR:${playbookName}"}' />
        </el-form-item>
        <el-form-item label="动作参数 JSON">
          <el-input v-model="actForm.paramsJson" type="textarea" :rows="3" class="mono"
                    placeholder='{"ip":"${sourceIp}","durationMinutes":"60"} 或 {"recipient":"soc","title":"告警：${alertTitle}"}' />
        </el-form-item>
        <el-form-item label="备注"><el-input v-model="actForm.remark" maxlength="255" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="actDialog = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="saveAction">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { soarApi } from '@/api'
import { permStore } from '@/utils/permission'

const EXEC_STATUSES = ['RUNNING', 'WAITING', 'WAITING_APPROVAL', 'SUCCEEDED', 'FAILED', 'CANCELLED']
const APPROVAL_STATUSES = ['PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED']
const ACTION_TYPES = ['WEBHOOK', 'BLOCK_IP', 'DISABLE_ACCOUNT', 'ISOLATE_HOST', 'NOTIFY', 'CREATE_TICKET']

const GRAPH_TEMPLATE = `{
  "start": "check",
  "nodes": [
    {"key": "check", "type": "CONDITION", "name": "等级判定",
     "config": {"branches": [{"expr": "threatLevel >= 4", "next": "block"}]},
     "next": "notify"},
    {"key": "block", "type": "ACTION", "name": "封禁源IP",
     "config": {"actionType": "BLOCK_IP", "url": "https://firewall.example.com/api/block",
                "params": {"ip": "\${sourceIp}", "durationMinutes": "60"}},
     "next": "notify", "retry": {"max": 2, "intervalSeconds": 5}, "timeoutSeconds": 60,
     "compensate": {"actionType": "NOTIFY", "name": "解封回滚",
                    "params": {"recipient": "netops", "title": "已解封 \${sourceIp}"}}},
    {"key": "notify", "type": "ACTION", "name": "通知值班",
     "config": {"actionType": "NOTIFY",
                "params": {"recipient": "soc", "title": "已处置：\${alertTitle}"}}}
  ]
}`

const activeTab = ref('playbooks')
const canWrite = computed(() => ['ADMIN', 'SEC_ADMIN'].includes(permStore.role))
const saving = ref(false)

const summary = ref({})
const playbooks = ref([])
const pbLoading = ref(false)
const executions = ref([])
const eLoading = ref(false)
const eTotal = ref(0)
const ePage = ref(1)
const eSize = ref(20)
const eQuery = reactive({ status: '', playbookCode: '', dryRun: null, alertId: '' })
const approvals = ref([])
const aLoading = ref(false)
const aTotal = ref(0)
const aPage = ref(1)
const aSize = ref(20)
const aQuery = reactive({ status: '', executionId: '' })
const actions = ref([])
const actLoading = ref(false)

// ---- 展示映射 ----
const levelText = (l) => ({ 5: '严重', 4: '高危', 3: '中危', 2: '低危', 1: '提示' }[l] || ('L' + l))
const riskText = (r) => ({ HIGH: '高', MEDIUM: '中', LOW: '低' }[r] || r || '-')
const riskTag = (r) => ({ HIGH: 'danger', MEDIUM: 'warning', LOW: 'info' }[r] || 'info')
const triggerText = (t) => ({ AUTO: '自动', MANUAL: '手动', SUBPB: '子流程' }[t] || t || '-')
const actionTypeText = (t) => ({
  WEBHOOK: 'Webhook 回调', BLOCK_IP: '封禁 IP', DISABLE_ACCOUNT: '禁用账号',
  ISOLATE_HOST: '隔离主机（预留）', NOTIFY: '站内通知', CREATE_TICKET: '创建工单'
}[t] || t)
const targetText = (t) => ({ FIREWALL: '防火墙', EDR: 'EDR', WEBHOOK: 'Webhook', OTHER: '其他' }[t] || t || '-')
const nodeTypeText = (t) => ({
  CONDITION: '条件', ACTION: '动作', APPROVAL: '人工审批', WAIT: '等待', PARALLEL: '并行',
  SUBPLAYBOOK: '子流程', COMPENSATE: '补偿动作'
}[t] || t)
const execStatusText = (s) => ({
  RUNNING: '运行中', WAITING: '等待中', WAITING_APPROVAL: '待审批',
  SUCCEEDED: '成功', FAILED: '失败', CANCELLED: '已取消'
}[s] || s)
const execStatusTag = (s) => ({
  RUNNING: 'primary', WAITING: 'warning', WAITING_APPROVAL: 'warning',
  SUCCEEDED: 'success', FAILED: 'danger', CANCELLED: 'info'
}[s] || 'info')
const nodeStatusText = (s) => ({
  RUNNING: '运行中', WAITING: '等待中', WAITING_APPROVAL: '待审批', SUCCEEDED: '成功',
  FAILED: '失败', SKIPPED: '已跳过', REJECTED: '已驳回', TIMED_OUT: '超时', CANCELLED: '已取消'
}[s] || s)
const nodeStatusTag = (s) => ({
  RUNNING: 'primary', WAITING: 'warning', WAITING_APPROVAL: 'warning', SUCCEEDED: 'success',
  FAILED: 'danger', SKIPPED: 'info', REJECTED: 'danger', TIMED_OUT: 'danger', CANCELLED: 'info'
}[s] || 'info')
const approvalStatusText = (s) => ({
  PENDING: '待审批', APPROVED: '已通过', REJECTED: '已驳回', EXPIRED: '已过期', CANCELLED: '已取消'
}[s] || s)
const approvalStatusTag = (s) => ({
  PENDING: 'warning', APPROVED: 'success', REJECTED: 'danger', EXPIRED: 'info', CANCELLED: 'info'
}[s] || 'info')
const isTerminal = (s) => ['SUCCEEDED', 'FAILED', 'CANCELLED'].includes(s)

function pretty(json) {
  if (!json) return '（无）'
  try { return JSON.stringify(JSON.parse(json), null, 2) } catch (e) { return json }
}

// ---- 加载 ----
async function loadSummary() {
  try {
    const res = await soarApi.summary(30)
    if (res?.data) summary.value = res.data
  } catch (e) { /* 拦截器已提示 */ }
}
async function loadPlaybooks() {
  pbLoading.value = true
  try {
    const res = await soarApi.playbooks()
    playbooks.value = res?.data || []
  } catch (e) { /* ignore */ } finally { pbLoading.value = false }
}
async function loadExecutions() {
  eLoading.value = true
  try {
    const params = { page: ePage.value, size: eSize.value }
    if (eQuery.status) params.status = eQuery.status
    if (eQuery.playbookCode?.trim()) params.playbookCode = eQuery.playbookCode.trim()
    if (eQuery.dryRun === 0 || eQuery.dryRun === 1) params.dryRun = eQuery.dryRun
    if (eQuery.alertId?.toString().trim()) params.alertId = eQuery.alertId.toString().trim()
    const res = await soarApi.executions(params)
    executions.value = res?.data?.list || []
    eTotal.value = res?.data?.total || 0
  } catch (e) { /* ignore */ } finally { eLoading.value = false }
}
async function loadApprovals() {
  aLoading.value = true
  try {
    const params = { page: aPage.value, size: aSize.value }
    if (aQuery.status) params.status = aQuery.status
    if (aQuery.executionId?.toString().trim()) params.executionId = aQuery.executionId.toString().trim()
    const res = await soarApi.approvals(params)
    approvals.value = res?.data?.list || []
    aTotal.value = res?.data?.total || 0
  } catch (e) { /* ignore */ } finally { aLoading.value = false }
}
async function loadActions() {
  actLoading.value = true
  try {
    const res = await soarApi.actions()
    actions.value = res?.data || []
  } catch (e) { /* ignore */ } finally { actLoading.value = false }
}
function reloadExecutions() { ePage.value = 1; loadExecutions() }
function reloadApprovals() { aPage.value = 1; loadApprovals() }
function refreshAll() { loadSummary(); loadPlaybooks(); loadExecutions(); loadApprovals(); loadActions() }
function onTabChange(name) {
  if (name === 'executions') loadExecutions()
  else if (name === 'approvals') loadApprovals()
  else if (name === 'actions') loadActions()
  else if (name === 'playbooks') loadPlaybooks()
}

// ---- 剧本 ----
const pbDialog = ref(false)
const pbForm = reactive({
  id: null, playbookCode: '', name: '', description: '', graphJson: '',
  triggerMinLevel: null, triggerAlertType: '', autoExecute: 0, dryRun: 0, enabled: 1, timeoutSeconds: 3600
})
function openPlaybook(row) {
  if (row) {
    Object.assign(pbForm, {
      id: row.id, playbookCode: row.playbookCode, name: row.name, description: row.description || '',
      graphJson: row.graphJson || '', triggerMinLevel: row.triggerMinLevel ?? null,
      triggerAlertType: row.triggerAlertType || '', autoExecute: row.autoExecute ? 1 : 0,
      dryRun: row.dryRun ? 1 : 0, enabled: row.enabled ? 1 : 0,
      timeoutSeconds: row.timeoutSeconds ?? 3600
    })
  } else {
    Object.assign(pbForm, {
      id: null, playbookCode: '', name: '', description: '', graphJson: GRAPH_TEMPLATE,
      triggerMinLevel: null, triggerAlertType: '', autoExecute: 0, dryRun: 0, enabled: 1, timeoutSeconds: 3600
    })
  }
  pbDialog.value = true
}
function formatGraph() {
  try {
    pbForm.graphJson = JSON.stringify(JSON.parse(pbForm.graphJson), null, 2)
  } catch (e) {
    ElMessage.warning('DAG 定义不是合法 JSON：' + e.message)
  }
}
async function savePlaybook() {
  saving.value = true
  try {
    const payload = { ...pbForm }
    if (payload.triggerMinLevel === '' ) payload.triggerMinLevel = null
    const res = await soarApi.savePlaybook(payload)
    if (res?.data) {
      ElMessage.success(`剧本已保存（v${res.data.version}）`)
      pbDialog.value = false
      await Promise.all([loadPlaybooks(), loadSummary()])
    }
  } catch (e) {
    // 校验失败信息由拦截器提示
  } finally { saving.value = false }
}
async function togglePlaybook(row, v) {
  try {
    await soarApi.togglePlaybook(row.id, v ? 1 : 0)
    row.enabled = v ? 1 : 0
    loadSummary()
  } catch (e) { /* ignore */ }
}
async function removePlaybook(row) {
  try {
    await ElMessageBox.confirm(`确认删除剧本「${row.name}」（${row.playbookCode}）？删除后不再触发，历史执行记录保留。`, '删除剧本', { type: 'warning' })
  } catch (e) { return }
  try {
    await soarApi.deletePlaybook(row.id)
    ElMessage.success('已删除')
    loadPlaybooks(); loadSummary()
  } catch (e) { /* ignore */ }
}

// ---- 手动运行 ----
const runDialog = ref(false)
const running = ref(false)
const runForm = reactive({ playbookId: null, playbookCode: '', playbookName: '', alertId: '', mode: 'default' })
function openRun(row) {
  Object.assign(runForm, { playbookId: row.id, playbookCode: row.playbookCode, playbookName: row.name, alertId: '', mode: row.dryRun === 1 ? 'dry' : 'default' })
  runDialog.value = true
}
async function runDryQuick(row) {
  try {
    const { value } = await ElMessageBox.prompt(`演练运行「${row.name}」：输入触发告警 ID（只记录轨迹，不发起外部调用）`, '演练运行', {
      inputPlaceholder: '告警 ID', inputPattern: /^\d+$/, inputErrorMessage: '告警 ID 必须为数字'
    })
    const res = await soarApi.runPlaybook(row.id, String(value).trim(), true)
    ElMessage.success(`演练已发起，执行 ID：${res?.data?.id ?? '-'}`)
    activeTab.value = 'executions'
    reloadExecutions(); loadSummary()
  } catch (e) { /* 取消或失败 */ }
}
async function submitRun() {
  if (!/^\d+$/.test(String(runForm.alertId).trim())) { ElMessage.warning('请输入数字告警 ID'); return }
  const dryRun = runForm.mode === 'dry' ? true : (runForm.mode === 'real' ? false : undefined)
  running.value = true
  try {
    const res = await soarApi.runPlaybook(runForm.playbookId, String(runForm.alertId).trim(), dryRun)
    ElMessage.success(`已提交运行，执行 ID：${res?.data?.id ?? '-'}（${dryRun === undefined ? '按剧本配置' : (dryRun ? '演练' : '真实执行')}）`)
    runDialog.value = false
    activeTab.value = 'executions'
    reloadExecutions(); loadSummary()
  } catch (e) { /* ignore */ } finally { running.value = false }
}

// ---- 执行轨迹 ----
const traceDrawer = ref(false)
const traceLoading = ref(false)
const trace = ref(null)
async function openTrace(row) {
  traceDrawer.value = true
  trace.value = { execution: row, nodeRuns: [], approvals: [] }
  await reloadTrace(row.id)
}
async function reloadTrace(id) {
  const execId = id || trace.value?.execution?.id
  if (!execId) return
  traceLoading.value = true
  try {
    const res = await soarApi.executionDetail(execId)
    if (res?.data) trace.value = res.data
  } catch (e) { /* ignore */ } finally { traceLoading.value = false }
}
async function cleanupExecutions() {
  try {
    await ElMessageBox.confirm('将按后端配置的保留天数（audit.soar.retention-days）逻辑删除已完结（成功/失败/已取消）的过期执行记录，并级联删除其节点轨迹与审批记录；进行中的执行不受影响。是否继续？', '清理过期执行记录', { type: 'warning' })
  } catch (e) { return }
  try {
    const res = await soarApi.cleanupExecutions()
    ElMessage.success(`已清理 ${res?.data?.cleaned ?? 0} 条过期执行记录（保留 ${res?.data?.retentionDays ?? '-'} 天）`)
    loadExecutions(); loadApprovals(); loadSummary()
  } catch (e) { /* ignore */ }
}
async function cancelExecution(row) {
  try {
    await ElMessageBox.confirm(`确认取消执行 ${row.id}？已完成的节点不会回滚。`, '取消执行', { type: 'warning' })
  } catch (e) { return }
  try {
    await soarApi.cancelExecution(row.id)
    ElMessage.success('已取消')
    loadExecutions(); loadSummary()
    if (trace.value?.execution?.id === row.id) reloadTrace(row.id)
  } catch (e) { /* ignore */ }
}

// ---- 审批 ----
async function decide(row, approve) {
  let remark = ''
  try {
    const { value } = await ElMessageBox.prompt(
      approve ? `通过「${row.actionName}」对 ${row.target} 的执行？` : `驳回「${row.actionName}」：请填写驳回原因`,
      approve ? '审批通过' : '审批驳回',
      { inputPlaceholder: approve ? '审批意见（可选）' : '驳回原因', inputValue: '',
        inputValidator: v => approve || (v && v.trim()) ? true : '驳回必须填写原因' })
    remark = value || ''
  } catch (e) { return }
  try {
    const res = await soarApi.decide(row.id, { approve, remark })
    ElMessage.success(`审批已${approve ? '通过' : '驳回'}：${approvalStatusText(res?.data?.status)}`)
    loadApprovals(); loadSummary()
    if (traceDrawer.value && trace.value?.execution?.id === row.executionId) reloadTrace(row.executionId)
  } catch (e) { /* ignore */ }
}

// ---- 动作目录 ----
const actDialog = ref(false)
const actForm = reactive({
  id: null, actionName: '', actionType: 'WEBHOOK', riskLevel: 'LOW', targetType: 'WEBHOOK',
  url: '', method: 'POST', timeoutMs: 5000, authToken: '', headersJson: '', bodyTemplate: '',
  paramsJson: '', remark: ''
})
function openAction(row) {
  if (row) {
    Object.assign(actForm, {
      id: row.id, actionName: row.actionName, actionType: row.actionType || 'WEBHOOK',
      riskLevel: row.riskLevel || 'LOW', targetType: row.targetType || 'OTHER',
      url: row.url || '', method: row.method || 'POST', timeoutMs: row.timeoutMs || 5000,
      authToken: row.authToken || '', headersJson: row.headersJson || '', bodyTemplate: row.bodyTemplate || '',
      paramsJson: row.paramsJson || '', remark: row.remark || ''
    })
  } else {
    Object.assign(actForm, {
      id: null, actionName: '', actionType: 'WEBHOOK', riskLevel: 'LOW', targetType: 'WEBHOOK',
      url: '', method: 'POST', timeoutMs: 5000, authToken: '', headersJson: '', bodyTemplate: '',
      paramsJson: '', remark: ''
    })
  }
  actDialog.value = true
}
async function saveAction() {
  saving.value = true
  try {
    await soarApi.saveAction({ ...actForm })
    ElMessage.success('动作已保存')
    actDialog.value = false
    loadActions()
  } catch (e) { /* ignore */ } finally { saving.value = false }
}
async function toggleAction(row, v) {
  try {
    await soarApi.toggleAction(row.id, v ? 1 : 0)
    row.enabled = v ? 1 : 0
  } catch (e) { /* ignore */ }
}
async function removeAction(row) {
  try {
    await ElMessageBox.confirm(`确认删除动作「${row.actionName}」？已被剧本引用的动作请先调整剧本，否则保存校验会失败。`, '删除动作', { type: 'warning' })
  } catch (e) { return }
  try {
    await soarApi.deleteAction(row.id)
    ElMessage.success('已删除')
    loadActions()
  } catch (e) { /* ignore */ }
}

// ---- 导出 ----
async function downloadBlob(promise, filename) {
  try {
    const res = await promise
    const blob = res instanceof Blob ? res : new Blob([res], { type: 'text/csv;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
    ElMessage.success(`已导出 ${filename}`)
  } catch (e) {
    ElMessage.error('导出失败：' + (e?.message || '请稍后重试'))
  }
}
function executionFilters() {
  const params = {}
  if (eQuery.status) params.status = eQuery.status
  if (eQuery.playbookCode?.trim()) params.playbookCode = eQuery.playbookCode.trim()
  if (eQuery.dryRun === 0 || eQuery.dryRun === 1) params.dryRun = eQuery.dryRun
  if (eQuery.alertId?.toString().trim()) params.alertId = eQuery.alertId.toString().trim()
  return params
}
function exportExecutions() {
  downloadBlob(soarApi.exportExecutions(executionFilters()), 'soar-executions.csv')
}
function exportApprovals() {
  const params = {}
  if (aQuery.status) params.status = aQuery.status
  if (aQuery.executionId?.toString().trim()) params.executionId = aQuery.executionId.toString().trim()
  downloadBlob(soarApi.exportApprovals(params), 'soar-approvals.csv')
}

onMounted(() => { refreshAll() })
</script>

<style scoped>
.tab-filter { margin-bottom: 8px; }
.tab-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 10px; }
.form-hint { margin-top: 12px; font-size: 12px; color: var(--el-text-color-secondary); line-height: 1.7; }
.muted { color: var(--el-text-color-secondary); font-size: 12px; }
.mono :deep(textarea) { font-family: Consolas, Monaco, monospace; font-size: 12px; line-height: 1.55; }
.drawer-section { margin-top: 16px; }
.section-title { font-size: 13px; font-weight: 600; margin-bottom: 8px; display: flex; align-items: center; gap: 8px; }
.node-io { padding: 4px 12px 8px; }
.raw-title { font-size: 12px; font-weight: 600; margin: 8px 0 4px; color: var(--el-text-color-regular); }
.raw-box { white-space: pre-wrap; word-break: break-all; background: var(--el-fill-color-lighter);
  color: var(--el-text-color-regular); border-radius: 6px; padding: 10px; font-size: 12px;
  line-height: 1.6; max-height: 200px; overflow: auto; margin: 0; font-family: Consolas, Monaco, monospace; }
</style>
