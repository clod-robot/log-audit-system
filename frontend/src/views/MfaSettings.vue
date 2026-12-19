<template>
  <div class="mfa-settings">
    <el-card>
      <template #header>
        <div class="card-header">
          <span><el-icon><Key /></el-icon> 双因素认证（MFA）</span>
          <el-tag :type="status.enabled ? 'success' : 'info'" size="small">
            {{ status.enabled ? '已启用' : '未启用' }}
          </el-tag>
        </div>
      </template>

      <el-alert type="info" :closable="false" show-icon style="margin-bottom:18px">
        依据等保三级「身份鉴别」要求，采用口令 + 动态口令（TOTP，基于 HMAC-SHA1 密码技术）两种组合鉴别。
        动态码每 30 秒更新，兼容 Google / Microsoft Authenticator、1Password 等主流验证器。
      </el-alert>

      <!-- 未启用：展示绑定流程 -->
      <template v-if="!status.enabled">
        <div v-if="!setup" class="mfa-intro">
          <p>启用后，登录时除密码外还需输入验证器 App 中的 6 位动态码，大幅提升账号安全性。</p>
          <el-button type="primary" @click="doSetup">开始绑定</el-button>
        </div>

        <div v-else class="mfa-bind">
          <el-steps :active="bindStep" finish-status="success" simple style="margin-bottom:20px">
            <el-step title="扫码绑定" />
            <el-step title="输入动态码确认" />
          </el-steps>

          <div v-if="bindStep === 0">
            <el-alert type="warning" :closable="false" show-icon style="margin-bottom:16px">
              请用验证器 App 扫描下方二维码（或手动输入密钥）。请务必保存好一次性恢复码，验证器丢失时可用它登录。
            </el-alert>
            <div class="secret-line">
              <span>手动密钥（在验证器 App 中「手动输入/输入密钥」处填写）：</span>
              <code>{{ setup.secret }}</code>
              <el-button size="small" @click="copy(setup.secret)">复制</el-button>
            </div>
            <div class="uri-line">
              <span>或复制完整配置链接：</span>
              <el-button size="small" @click="copy(setup.provisioningUri)">复制 otpauth 链接</el-button>
            </div>
            <div class="recovery-box">
              <div class="recovery-title">一次性恢复码（仅显示一次，请妥善保存）：</div>
              <div class="recovery-codes">
                <el-tag v-for="c in setup.recoveryCodes" :key="c" type="warning" effect="plain">{{ c }}</el-tag>
              </div>
              <el-button size="small" @click="copy(setup.recoveryCodes.join('\n'))">复制全部</el-button>
            </div>
            <el-button type="primary" style="margin-top:16px" @click="bindStep = 1">我已保存，下一步</el-button>
          </div>

          <div v-else>
            <el-alert type="info" :closable="false" show-icon style="margin-bottom:16px">
              请输入验证器 App 当前显示的 6 位动态码以确认绑定生效。
            </el-alert>
            <el-input v-model="enableCode" placeholder="6 位动态码" maxlength="6" style="max-width:240px" />
            <div>
              <el-button type="primary" style="margin-top:14px" :loading="loading" @click="doEnable">确认启用</el-button>
              <el-button style="margin-top:14px" @click="resetBind">取消</el-button>
            </div>
          </div>
        </div>
      </template>

      <!-- 已启用：展示状态与解绑 -->
      <template v-else>
        <div class="mfa-enabled">
          <el-descriptions :column="1" border>
            <el-descriptions-item label="认证方式">TOTP 动态口令（HMAC-SHA1 / 30秒 / 6位）</el-descriptions-item>
            <el-descriptions-item label="剩余恢复码">{{ status.recoveryRemaining }} 个</el-descriptions-item>
            <el-descriptions-item label="状态"><el-tag type="success" size="small">生效中</el-tag></el-descriptions-item>
          </el-descriptions>
          <div class="disable-area">
            <span>关闭双因素认证：</span>
            <el-input v-model="disableCode" placeholder="动态码或恢复码" maxlength="13" style="max-width:220px" />
            <el-button type="danger" :loading="loading" @click="doDisable">解绑</el-button>
          </div>
        </div>
      </template>
    </el-card>

    <!-- 自助修改密码（密码过期/重置后也可在此修改） -->
    <el-card style="margin-top: 16px">
      <template #header>
        <div class="card-header">
          <span><el-icon><Lock /></el-icon> 修改密码</span>
        </div>
      </template>
      <el-alert type="info" :closable="false" show-icon style="margin-bottom: 16px">
        修改成功后当前账号已签发的全部旧登录会话立即失效，并自动为当前页面换发新令牌。
      </el-alert>
      <el-form label-width="96px" style="max-width: 460px">
        <el-form-item label="原密码">
          <el-input v-model="pwdForm.oldPassword" type="password" show-password autocomplete="current-password" />
        </el-form-item>
        <el-form-item label="新密码">
          <el-input v-model="pwdForm.newPassword" type="password" show-password autocomplete="new-password"
                    placeholder="至少 10 位，含大小写字母、数字、特殊字符" />
        </el-form-item>
        <el-form-item label="确认新密码">
          <el-input v-model="pwdForm.confirm" type="password" show-password autocomplete="new-password"
                    @keyup.enter="doChangePassword" />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="pwdLoading" @click="doChangePassword">修改密码</el-button>
        </el-form-item>
      </el-form>
    </el-card>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { authApi } from '@/api'
import { setToken } from '@/api/request'

const loading = ref(false)
const pwdLoading = ref(false)
const pwdForm = reactive({ oldPassword: '', newPassword: '', confirm: '' })
const status = reactive({ enabled: false, recoveryRemaining: 0 })
const setup = ref(null)
const bindStep = ref(0)
const enableCode = ref('')
const disableCode = ref('')

async function loadStatus() {
  try {
    const res = await authApi.mfaStatus()
    status.enabled = !!res?.data?.enabled
    status.recoveryRemaining = res?.data?.recoveryRemaining || 0
  } catch (e) { /* 拦截器提示 */ }
}

async function doSetup() {
  loading.value = true
  try {
    const res = await authApi.mfaSetup()
    setup.value = res?.data
    bindStep.value = 0
  } catch (e) {
    ElMessage.error(e?.response?.data?.message || '初始化失败')
  } finally {
    loading.value = false
  }
}

async function doEnable() {
  if (!/^\d{6}$/.test(enableCode.value)) {
    ElMessage.warning('请输入 6 位动态码')
    return
  }
  loading.value = true
  try {
    await authApi.mfaEnable(enableCode.value)
    ElMessage.success('双因素认证已启用')
    setup.value = null
    enableCode.value = ''
    await loadStatus()
  } catch (e) {
    ElMessage.error(e?.response?.data?.message || '启用失败，请检查动态码')
  } finally {
    loading.value = false
  }
}

async function doDisable() {
  if (!disableCode.value.trim()) {
    ElMessage.warning('请输入动态码或恢复码')
    return
  }
  try {
    await ElMessageBox.confirm('关闭后登录将不再要求动态码，确定继续？', '警告', { type: 'warning' })
  } catch (e) { return }
  loading.value = true
  try {
    await authApi.mfaDisable(disableCode.value.trim())
    ElMessage.success('已关闭双因素认证')
    disableCode.value = ''
    await loadStatus()
  } catch (e) {
    ElMessage.error(e?.response?.data?.message || '解绑失败')
  } finally {
    loading.value = false
  }
}

function resetBind() {
  setup.value = null
  bindStep.value = 0
  enableCode.value = ''
}

function copy(text) {
  if (navigator.clipboard) navigator.clipboard.writeText(text).then(() => ElMessage.success('已复制'))
  else ElMessage.warning('当前环境不支持自动复制，请手动复制')
}

async function doChangePassword() {
  if (!pwdForm.oldPassword) {
    ElMessage.warning('请输入原密码')
    return
  }
  if (!pwdForm.newPassword) {
    ElMessage.warning('请输入新密码')
    return
  }
  if (pwdForm.newPassword !== pwdForm.confirm) {
    ElMessage.warning('两次输入的新密码不一致')
    return
  }
  pwdLoading.value = true
  try {
    const res = await authApi.changePassword({
      oldPassword: pwdForm.oldPassword,
      newPassword: pwdForm.newPassword
    })
    const token = res?.data?.token
    if (token) setToken(token) // 旧令牌已全部吊销，换发新令牌保持当前会话
    ElMessage.success('密码修改成功')
    pwdForm.oldPassword = ''
    pwdForm.newPassword = ''
    pwdForm.confirm = ''
  } catch (e) {
    /* 拦截器已提示错误信息 */
  } finally {
    pwdLoading.value = false
  }
}

onMounted(loadStatus)
</script>

<style scoped>
.card-header { display: flex; align-items: center; justify-content: space-between; }
.card-header span { display: flex; align-items: center; gap: 6px; font-weight: 600; }
.mfa-intro p { color: #606266; line-height: 1.7; margin-bottom: 16px; }
.qr-box { display: flex; justify-content: center; padding: 12px; background: #fff; border: 1px solid #ebeef5; border-radius: 8px; width: fit-content; margin: 0 auto 16px; }
.secret-line { display: flex; align-items: center; gap: 8px; margin-bottom: 16px; }
.secret-line code { background: #f4f4f5; padding: 4px 8px; border-radius: 4px; word-break: break-all; }
.recovery-box { background: #fdf6ec; border: 1px solid #faecd8; border-radius: 8px; padding: 14px; }
.recovery-title { font-size: 13px; color: #e6a23c; margin-bottom: 10px; }
.recovery-codes { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; }
.disable-area { display: flex; align-items: center; gap: 10px; margin-top: 20px; flex-wrap: wrap; }
</style>
