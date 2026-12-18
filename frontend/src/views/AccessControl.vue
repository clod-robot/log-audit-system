<template>
  <div class="page-container">
    <el-row :gutter="16" class="stat-row">
      <el-col :xs="24" :sm="8">
        <div class="stat-card"><div class="stat-icon" style="background:linear-gradient(135deg,#1a56db,#409eff)"><el-icon :size="26"><User /></el-icon></div>
          <div class="stat-info"><div class="stat-value">{{ users.length }}</div><div class="stat-label">系统用户</div></div></div>
      </el-col>
      <el-col :xs="24" :sm="8">
        <div class="stat-card"><div class="stat-icon" style="background:linear-gradient(135deg,#7b1fa2,#ba68c8)"><el-icon :size="26"><Key /></el-icon></div>
          <div class="stat-info"><div class="stat-value">{{ roles.length }}</div><div class="stat-label">角色定义</div></div></div>
      </el-col>
      <el-col :xs="24" :sm="8">
        <div class="stat-card"><div class="stat-icon" style="background:linear-gradient(135deg,#ff7d00,#ffb74d)"><el-icon :size="26"><Lock /></el-icon></div>
          <div class="stat-info"><div class="stat-value">{{ permissionCount }}</div><div class="stat-label">可配置权限点</div></div></div>
      </el-col>
    </el-row>

    <div class="table-card">
      <el-tabs v-model="activeTab">
        <el-tab-pane label="用户管理" name="users">
          <div class="toolbar">
            <el-button type="primary" icon="Plus" size="small" @click="openUser()">新增用户</el-button>
            <span class="tip">编辑用户不填密码则保持原密码；支持多角色与数据范围覆盖。</span>
          </div>
          <el-table :data="users" border stripe size="small" style="width:100%" v-loading="loading">
            <el-table-column prop="username" label="用户名" width="130" />
            <el-table-column prop="realName" label="姓名" width="120" />
            <el-table-column label="角色" min-width="160">
              <template #default="{ row }">
                <el-tag v-for="r in row.roles || [row.role]" :key="r" size="small" style="margin-right:4px">{{ r }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="nodeCode" label="所属节点" width="130" />
            <el-table-column label="数据范围" width="140">
              <template #default="{ row }"><el-tag size="small" effect="plain">{{ scopeText(row.dataScopeOverride) }}</el-tag></template>
            </el-table-column>
            <el-table-column label="状态" width="90" align="center">
              <template #default="{ row }"><el-tag :type="row.status ? 'success' : 'danger'" size="small">{{ row.status ? '启用' : '禁用' }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="lastLoginTime" label="最后登录" width="160">
              <template #default="{ row }">{{ fmt(row.lastLoginTime) }}</template>
            </el-table-column>
            <el-table-column label="操作" width="200" fixed="right">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="openUser(row)">编辑</el-button>
                <el-button link :type="row.status ? 'danger' : 'success'" size="small" @click="toggleUser(row)">{{ row.status ? '禁用' : '启用' }}</el-button>
                <el-button link type="warning" size="small" @click="unlockUser(row)">解锁</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>

        <el-tab-pane label="角色与权限" name="roles">
          <div class="toolbar">
            <el-button type="primary" icon="Plus" size="small" @click="openRole()">新增角色</el-button>
            <span class="tip">内置角色不可删除；数据范围决定用户可访问的日志/资产范围。</span>
          </div>
          <el-table :data="roles" border stripe size="small" style="width:100%">
            <el-table-column prop="roleCode" label="角色编码" width="140" />
            <el-table-column prop="roleName" label="角色名称" width="140" />
            <el-table-column label="数据范围" width="150">
              <template #default="{ row }"><el-tag size="small" effect="dark" type="warning">{{ scopeText(row.dataScope) }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="description" label="说明" min-width="180" />
            <el-table-column label="权限点" min-width="220">
              <template #default="{ row }">
                <span class="perm-text">{{ row.permissions === '*' ? '全部权限 (*)' : row.permissions }}</span>
              </template>
            </el-table-column>
            <el-table-column label="操作" width="130" fixed="right">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="openRole(row)">编辑</el-button>
                <el-button link type="danger" size="small" :disabled="row.builtin === 1" @click="removeRole(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>
      </el-tabs>
    </div>

    <el-dialog v-model="userDialog" :title="userForm.id ? '编辑用户' : '新增用户'" width="600px">
      <el-form :model="userForm" label-width="90px">
        <el-row :gutter="12">
          <el-col :xs="24" :sm="12"><el-form-item label="用户名"><el-input v-model="userForm.username" :disabled="!!userForm.id" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="姓名"><el-input v-model="userForm.realName" /></el-form-item></el-col>
        </el-row>
        <el-form-item :label="userForm.id ? '重置密码' : '初始密码'">
          <el-input v-model="userForm.password" type="password" show-password :placeholder="userForm.id ? '不填则保持原密码' : '至少8位'" />
        </el-form-item>
        <el-form-item label="角色">
          <el-select v-model="userForm.roles" multiple style="width:100%">
            <el-option v-for="r in roles" :key="r.roleCode" :label="`${r.roleName} (${r.roleCode})`" :value="r.roleCode" />
          </el-select>
        </el-form-item>
        <el-row :gutter="12">
          <el-col :xs="24" :sm="12"><el-form-item label="所属节点"><el-input v-model="userForm.nodeCode" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="数据范围">
            <el-select v-model="userForm.dataScopeOverride" clearable placeholder="跟随角色" style="width:100%">
              <el-option v-for="s in scopes" :key="s.value" :label="s.label" :value="s.value" />
            </el-select>
          </el-form-item></el-col>
        </el-row>
        <el-form-item label="状态"><el-switch v-model="userForm.enabled" active-text="启用" inactive-text="禁用" /></el-form-item>
        <el-row :gutter="12">
          <el-col :xs="24" :sm="12"><el-form-item label="邮箱"><el-input v-model="userForm.email" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="手机"><el-input v-model="userForm.phone" /></el-form-item></el-col>
        </el-row>
      </el-form>
      <template #footer><el-button @click="userDialog=false">取消</el-button><el-button type="primary" @click="saveUser">保存</el-button></template>
    </el-dialog>

    <el-dialog v-model="roleDialog" :title="roleForm.id ? '编辑角色' : '新增角色'" width="640px">
      <el-form :model="roleForm" label-width="90px">
        <el-row :gutter="12">
          <el-col :xs="24" :sm="12"><el-form-item label="角色编码"><el-input v-model="roleForm.roleCode" :disabled="!!roleForm.id" /></el-form-item></el-col>
          <el-col :xs="24" :sm="12"><el-form-item label="角色名称"><el-input v-model="roleForm.roleName" /></el-form-item></el-col>
        </el-row>
        <el-form-item label="数据范围">
          <el-select v-model="roleForm.dataScope" style="width:100%">
            <el-option v-for="s in scopes" :key="s.value" :label="s.label" :value="s.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="说明"><el-input v-model="roleForm.description" /></el-form-item>
        <el-form-item label="权限点">
          <el-checkbox v-model="roleForm.allPerms">全部权限 (*)</el-checkbox>
          <el-checkbox-group v-model="roleForm.permList" :disabled="roleForm.allPerms" style="margin-top:8px">
            <el-checkbox v-for="(desc, code) in permissions" :key="code" :value="code" style="width:32%;margin:4px 0">{{ desc }}</el-checkbox>
          </el-checkbox-group>
        </el-form-item>
      </el-form>
      <template #footer><el-button @click="roleDialog=false">取消</el-button><el-button type="primary" @click="saveRole">保存</el-button></template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { accessApi, authApi } from '@/api'

const scopes = [
  { value:'ALL', label:'全部数据' }, { value:'NODE', label:'本节点' }, { value:'SELF', label:'仅本人' }
]
const scopeText = s => ({ ALL:'全部', NODE:'本节点', SELF:'仅本人' }[s] || s || '跟随角色')
const fmt = t => t ? String(t).replace('T',' ').slice(0,19) : '-'

const activeTab = ref('users'), loading = ref(false)
const users = ref([]), roles = ref([]), permissions = ref({})
const permissionCount = computed(() => Object.keys(permissions.value).length)
const userDialog = ref(false), roleDialog = ref(false)
const userForm = reactive({}), roleForm = reactive({})

async function loadAll() {
  loading.value = true
  try {
    const [u, r, p] = await Promise.all([accessApi.users(), accessApi.roles(), accessApi.permissions()])
    users.value = u?.data || []
    roles.value = r?.data || []
    permissions.value = p?.data || {}
  } catch (e) { /* ignore */ }
  finally { loading.value = false }
}
function openUser(row) {
  Object.keys(userForm).forEach(k => delete userForm[k])
  Object.assign(userForm, row ? {
    id: row.id, username: row.username, realName: row.realName, email: row.email, phone: row.phone,
    roles: row.roles || [row.role], nodeCode: row.nodeCode,
    dataScopeOverride: row.dataScopeOverride || '', enabled: row.status !== 0, password: ''
  } : { id:null, username:'', realName:'', email:'', phone:'', roles:[], nodeCode:'', dataScopeOverride:'', enabled:true, password: '' })
  userDialog.value = true
}
async function saveUser() {
  try {
    const body = { ...userForm, status: userForm.enabled ? '1' : '0', roles: (userForm.roles || []).join(',') }
    delete body.enabled
    const res = await accessApi.saveUser(body)
    if (res?.code && res.code !== 200) { ElMessage.error(res.message || '保存失败'); return }
    userDialog.value = false
    ElMessage.success('用户已保存')
    loadAll()
  } catch (e) { /* ignore */ }
}
function toggleUser(row) {
  accessApi.toggleUser(row.id, row.status ? 0 : 1).then(() => { loadAll(); ElMessage.success('状态已更新') }).catch(()=>{})
}
/** 管理员解锁：清除该账号的登录失败计数与 1 小时锁定（账号被恶意输错密码锁死时使用） */
async function unlockUser(row) {
  try {
    await ElMessageBox.confirm(`确认清除账号「${row.username}」的登录失败计数与锁定？`, '解锁确认', { type: 'warning' })
  } catch { return }
  try {
    const res = await authApi.unlock(row.username)
    if (res?.code && res.code !== 200) { ElMessage.error(res.message || '解锁失败'); return }
    ElMessage.success(`账号「${row.username}」已解锁，可正常登录`)
  } catch (e) { /* ignore */ }
}
function openRole(row) {
  Object.keys(roleForm).forEach(k => delete roleForm[k])
  const perms = row?.permissions || ''
  Object.assign(roleForm, row ? {
    id: row.id, roleCode: row.roleCode, roleName: row.roleName, description: row.description,
    dataScope: row.dataScope, allPerms: perms === '*',
    permList: perms === '*' ? [] : perms.split(',').filter(Boolean)
  } : { id:null, roleCode:'', roleName:'', description:'', dataScope:'SELF', allPerms:false, permList:[] })
  roleDialog.value = true
}
async function saveRole() {
  try {
    const body = { id: roleForm.id, roleCode: roleForm.roleCode, roleName: roleForm.roleName,
      description: roleForm.description, dataScope: roleForm.dataScope,
      permissions: roleForm.allPerms ? '*' : roleForm.permList.join(','), enabled:1 }
    const res = await accessApi.saveRole(body)
    if (res?.code && res.code !== 200) { ElMessage.error(res.message || '保存失败'); return }
    roleDialog.value = false
    ElMessage.success('角色已保存')
    loadAll()
  } catch (e) { /* ignore */ }
}
function removeRole(row) {
  ElMessageBox.confirm(`删除角色「${row.roleName}」？`,'提示',{type:'warning'}).then(async () => {
    await accessApi.removeRole(row.id); ElMessage.success('已删除'); loadAll()
  }).catch(()=>{})
}
onMounted(loadAll)
</script>

<style scoped>
.stat-row { margin-bottom: 16px; }
.toolbar { display:flex; align-items:center; gap:14px; margin-bottom:12px; flex-wrap:wrap; }
.tip { font-size:12px; color:#909399; }
.perm-text { font-size:11px; color:#606266; word-break:break-all; }
</style>
