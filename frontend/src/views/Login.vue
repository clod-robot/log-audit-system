<template>
  <div class="login-page">
    <div class="login-bg"></div>

    <!-- 启动加载动画：雷达扫描 -> 真相只有一个 -> 淡出进入登录 -->
    <transition name="boot-fade">
      <div v-if="bootVisible" class="boot-cover">
        <div class="boot-grid"></div>
        <span class="boot-corner tl"></span>
        <span class="boot-corner tr"></span>
        <span class="boot-corner bl"></span>
        <span class="boot-corner br"></span>
        <i v-for="n in 12" :key="n" class="boot-particle" :style="particleStyle(n)"></i>

        <div v-if="bootPhase === 'loading'" class="boot-loader">
          <div class="boot-radar">
            <span class="boot-ring r1"></span>
            <span class="boot-ring r2"></span>
            <span class="boot-ring r3"></span>
            <span class="boot-scan"></span>
            <span class="boot-cross x"></span>
            <span class="boot-cross y"></span>
            <div class="boot-core">
              <span class="boot-pct">{{ bootProgress }}<small>%</small></span>
              <span class="boot-core-label">ANALYZING</span>
            </div>
          </div>
          <div class="boot-step">{{ loadSteps[bootStep] }}<span class="boot-dots">...</span></div>
          <div class="boot-bar"><i :style="{ width: bootProgress + '%' }"></i></div>
          <button class="boot-skip" @click="skipBoot">跳过动画</button>
        </div>

        <div v-else class="boot-reveal">
          <div class="reveal-line"></div>
          <div class="reveal-text">真相只有一个</div>
          <div class="reveal-sub">让每一条日志都成为证据</div>
          <div class="reveal-line"></div>
        </div>
      </div>
    </transition>

    <!-- 全屏登录锁定阻断页：连续失败 5 次后锁定 1 小时，刷新不消失 -->
    <div v-if="blocked" class="block-cover">
      <div class="block-icon">⚠</div>
      <div class="block-title">登录失败次数过多<br />此账号已被临时锁定</div>
      <div class="block-countdown">
        <span class="block-cd-time">{{ blockCountdown }}</span>
      </div>
    </div>

    <div class="login-box">
      <div class="login-header">
        <el-icon :size="44" color="#409eff"><DataBoard /></el-icon>
        <h1>日志审计与安全分析平台</h1>
        <p>Log Audit & Security Analytics Platform</p>
      </div>
      <el-form ref="formRef" :model="form" :rules="rules" size="large" class="login-form">
        <el-form-item prop="username">
          <el-input v-model="form.username" placeholder="请输入用户名" prefix-icon="User" />
        </el-form-item>
        <el-form-item prop="password">
          <el-input v-model="form.password" type="password" placeholder="请输入密码"
                    prefix-icon="Lock" show-password @keyup.enter="handleLogin" />
        </el-form-item>
        <el-form-item v-if="!USE_MOCK" prop="captchaCode">
          <el-input v-model="form.captchaCode" placeholder="请输入验证码" prefix-icon="Key"
                    maxlength="6" @keyup.enter="handleLogin">
            <template #append>
              <div class="captcha-wrap">
                <img :src="captcha.image" :data-captcha-id="captcha.id" class="captcha-img"
                     alt="验证码" title="点击刷新验证码" @click="refreshCaptcha" />
                <div v-if="captchaMasked" class="captcha-mask" @click="refreshCaptcha">
                  <span>点击刷新获取验证码</span>
                </div>
              </div>
            </template>
          </el-input>
        </el-form-item>
        <el-button type="primary" class="login-btn" :loading="loading" @click="handleLogin">
          登 录
        </el-button>
      </el-form>
      <div class="login-footer" v-if="USE_MOCK">
        <span>演示模式：admin / admin123（数据为模拟数据）</span>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onUnmounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { authApi } from '@/api'
import { USE_MOCK, setToken } from '@/api/request'
import { loadPermissions } from '@/utils/permission'

const router = useRouter()
const route = useRoute()
const formRef = ref()
const loading = ref(false)
const captcha = reactive({ id: '', image: '' })
/** 验证码过期遮罩：超过 5 分钟未使用（与后端 TTL 300s 对齐）或主动刷新时显示 */
const captchaMasked = ref(false)
let captchaTimer = null
/** 验证码展示后倒计时（毫秒），与后端 CaptchaService TTL_SECONDS=300 保持一致 */
const CAPTCHA_TTL_MS = 5 * 60 * 1000
const form = reactive({ username: '', password: '', captchaCode: '' })

// ================= 登录锁定全屏阻断 =================
/** 后端：连续失败 5 次（客户端|账号 双维度）锁定 1 小时 */
const blocked = ref(false)
const blockRemain = ref(0) // 剩余秒数
let blockTimer = null

const blockCountdown = computed(() => {
  const s = Math.max(0, Math.ceil(blockRemain.value))
  const h = String(Math.floor(s / 3600)).padStart(2, '0')
  const m = String(Math.floor((s % 3600) / 60)).padStart(2, '0')
  const sec = String(s % 60).padStart(2, '0')
  return `${h}:${m}:${sec}`
})

/** 进入全屏阻断状态；倒计时结束自动恢复登录表单（后端同步重置计数） */
function startBlock(seconds, maxFail) {
  blockRemain.value = Math.max(1, Math.ceil(seconds))
  blocked.value = true
  if (blockTimer) clearInterval(blockTimer)
  blockTimer = setInterval(() => {
    blockRemain.value -= 1
    if (blockRemain.value <= 0) {
      clearInterval(blockTimer)
      blockTimer = null
      blocked.value = false
      localStorage.removeItem('audit_last_username')
      fetchCaptcha()
    }
  }, 1000)
}

/** 页面加载/刷新时查询后端锁定状态，锁定中则直接阻断（防止刷新绕过） */
async function checkLockOnMount() {
  if (USE_MOCK) return
  const lastUser = localStorage.getItem('audit_last_username')
  if (!lastUser) return
  try {
    const res = await authApi.lockStatus(lastUser)
    if (res?.data?.locked) {
      startBlock(res.data.remainingSeconds || 3600, res.data.maxFail)
    }
  } catch (e) { /* 查询失败不阻断正常登录 */ }
}
const rules = {
  username: [{ required: true, message: '请输入用户名', trigger: 'blur' }],
  password: [
    { required: true, message: '请输入密码', trigger: 'blur' },
    { min: 6, message: '密码至少 6 位', trigger: 'blur' }
  ],
  captchaCode: [{ required: true, message: '请输入验证码', trigger: 'blur' }]
}

// ================= 启动加载动画 =================
const bootVisible = ref(true)
const bootPhase = ref('loading')   // loading -> reveal
const bootProgress = ref(0)
const bootStep = ref(0)
const loadSteps = [
  '正在初始化安全引擎',
  '正在校准日志雷达',
  '正在串联证据链',
  '正在绘制真相拼图'
]
let bootProgressTimer = null
let bootRevealTimer = null

function particleStyle(n) {
  const angle = n * (360 / 12) * Math.PI / 180
  const radius = 150 + (n % 4) * 26
  return {
    left: `calc(50% + ${Math.round(Math.cos(angle) * radius)}px)`,
    top: `calc(50% + ${Math.round(Math.sin(angle) * radius)}px)`,
    animationDelay: `${(n % 5) * 0.34}s`
  }
}

function startBoot() {
  const duration = 1600
  const startedAt = performance.now()
  bootProgressTimer = setInterval(() => {
    const ratio = Math.min(1, (performance.now() - startedAt) / duration)
    bootProgress.value = Math.round(ratio * 100)
    bootStep.value = Math.min(loadSteps.length - 1, Math.floor(bootProgress.value / 25))
    if (ratio >= 1) {
      clearInterval(bootProgressTimer)
      bootPhase.value = 'reveal'
      bootRevealTimer = setTimeout(() => { bootVisible.value = false }, 1200)
    }
  }, 40)
}

function skipBoot() {
  clearInterval(bootProgressTimer)
  clearTimeout(bootRevealTimer)
  bootVisible.value = false
}

/** 拉取新验证码并启动 5 分钟有效期倒计时 */
async function fetchCaptcha() {
  if (USE_MOCK) return
  try {
    const res = await authApi.captcha()
    captcha.id = res?.data?.captchaId || ''
    captcha.image = res?.data?.image || ''
    form.captchaCode = ''
    captchaMasked.value = false
    if (captchaTimer) clearTimeout(captchaTimer)
    captchaTimer = setTimeout(() => {
      captchaMasked.value = true
      form.captchaCode = ''
    }, CAPTCHA_TTL_MS)
  } catch (e) { /* 网络异常由拦截器提示 */ }
}

/** 点击验证码图片/灰遮罩：当前验证码失效并盖灰遮罩，需再次点击遮罩才真正拉取新码 */
function refreshCaptcha() {
  if (USE_MOCK) return
  if (captchaMasked.value) {
    fetchCaptcha()
  } else {
    if (captchaTimer) clearTimeout(captchaTimer)
    captchaMasked.value = true
    form.captchaCode = ''
  }
}

function handleLogin() {
  formRef.value.validate(async valid => {
    if (!valid || blocked.value) return
    loading.value = true
    localStorage.setItem('audit_last_username', form.username.trim())
    try {
      if (USE_MOCK) {
        if (form.username !== 'admin' || form.password !== 'admin123') {
          ElMessage.error('用户名或密码错误')
          return
        }
        setToken('demo-' + btoa(form.username + ':' + Date.now()))
      } else {
        const res = await authApi.login({
          username: form.username, password: form.password,
          captchaId: captcha.id, captchaCode: form.captchaCode
        })
        const token = res?.data?.token
        if (!token) throw new Error('登录响应缺少令牌')
        setToken(token)
      }
      ElMessage.success('登录成功')
      try { await loadPermissions(true) } catch (e) { /* 守卫会兜底加载 */ }
      router.push('/dashboard')
    } catch (err) {
      if (!err?.response) ElMessage.error(err?.message || '登录失败')
      // 无论 401 还是 429，登录失败后立即核对锁定状态：达到 5 次即切全屏阻断页
      checkLockOnMount()
      fetchCaptcha()
    } finally {
      loading.value = false
    }
  })
}

onMounted(() => {
  startBoot()
  fetchCaptcha()
  checkLockOnMount()
  if (route.query.reason === 'timeout') ElMessage.warning('长时间未操作，已自动退出，请重新登录')
})

onUnmounted(() => {
  if (captchaTimer) clearTimeout(captchaTimer)
  if (bootProgressTimer) clearInterval(bootProgressTimer)
  if (bootRevealTimer) clearTimeout(bootRevealTimer)
  if (blockTimer) clearInterval(blockTimer)
})
</script>

<style scoped>
.login-page {
  height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  position: relative;
  overflow: hidden;
}
.login-bg {
  position: absolute;
  inset: 0;
  background:
    radial-gradient(circle at 20% 30%, rgba(26,86,219,0.25), transparent 40%),
    radial-gradient(circle at 80% 70%, rgba(64,158,255,0.2), transparent 40%),
    linear-gradient(135deg, #0a1633 0%, #122751 100%);
}
.login-bg::after {
  content: '';
  position: absolute;
  inset: 0;
  background-image:
    linear-gradient(rgba(64,158,255,0.05) 1px, transparent 1px),
    linear-gradient(90deg, rgba(64,158,255,0.05) 1px, transparent 1px);
  background-size: 40px 40px;
}
.login-box {
  position: relative;
  z-index: 1;
  width: min(420px, calc(100vw - 32px));
  max-height: calc(100vh - 24px);
  overflow-y: auto;
  background: rgba(255,255,255,0.98);
  border-radius: 16px;
  padding: clamp(20px, 5vw, 40px);
  box-shadow: 0 20px 60px rgba(0,0,0,0.4);
}
.login-header { text-align: center; margin-bottom: clamp(18px, 4vw, 30px); }
.login-header h1 { font-size: clamp(16px, 4.5vw, 22px); margin: 14px 0 6px; color: #1a2b4a; }
.login-header p { font-size: 12px; color: #909399; margin: 0; letter-spacing: 0.5px; }
.login-btn { width: 100%; height: 44px; font-size: 16px; letter-spacing: 4px; }
.captcha-wrap { position: relative; width: 92px; height: 32px; }
.captcha-img {
  width: 92px; height: 32px; display: block; cursor: pointer;
  object-fit: fill; background: #fff; border-radius: 0 4px 4px 0;
}
.captcha-mask {
  position: absolute; inset: 0; display: flex; align-items: center; justify-content: center;
  background: rgba(96, 98, 102, 0.82); color: #fff; cursor: pointer;
  border-radius: 0 4px 4px 0; text-align: center; line-height: 1.2;
}
.captcha-mask span { font-size: 11px; letter-spacing: 0.3px; }
.login-footer { text-align: center; margin-top: 20px; color: #a0a8b8; font-size: 12px; }

/* ============ 启动加载动画 ============ */
.boot-cover {
  position: absolute; inset: 0; z-index: 50;
  display: flex; align-items: center; justify-content: center; flex-direction: column;
  background: radial-gradient(circle at 50% 45%, #122a5e 0%, #071127 60%, #040a17 100%);
  overflow: hidden;
}
.boot-grid {
  position: absolute; inset: -50%;
  background-image:
    linear-gradient(rgba(64,158,255,0.07) 1px, transparent 1px),
    linear-gradient(90deg, rgba(64,158,255,0.07) 1px, transparent 1px);
  background-size: 44px 44px;
  transform: perspective(600px) rotateX(58deg) translateY(18%);
  animation: bootGrid 6s linear infinite;
}
@keyframes bootGrid { to { background-position: 0 44px, 44px 0; } }

.boot-corner { position: absolute; width: 34px; height: 34px; border-color: rgba(64,158,255,0.55); border-style: solid; }
.boot-corner.tl { top: 24px; left: 24px; border-width: 2px 0 0 2px; }
.boot-corner.tr { top: 24px; right: 24px; border-width: 2px 2px 0 0; }
.boot-corner.bl { bottom: 24px; left: 24px; border-width: 0 0 2px 2px; }
.boot-corner.br { bottom: 24px; right: 24px; border-width: 0 2px 2px 0; }

.boot-particle {
  position: absolute; width: 3px; height: 3px; border-radius: 50%;
  background: #64b8ff; box-shadow: 0 0 8px #409eff;
  animation: bootFloat 3s ease-in-out infinite;
}
@keyframes bootFloat { 0%,100% { opacity: 0.18; transform: translateY(0); } 50% { opacity: 0.9; transform: translateY(-9px); } }

.boot-loader { position: relative; z-index: 2; display: flex; flex-direction: column; align-items: center; }
.boot-radar { position: relative; width: 190px; height: 190px; margin-bottom: 30px; }
.boot-ring {
  position: absolute; border-radius: 50%; border: 1px solid rgba(64,158,255,0.35);
  animation: bootPulse 2.4s ease-out infinite;
}
.boot-ring.r1 { inset: 0; }
.boot-ring.r2 { inset: 22px; animation-delay: 0.45s; }
.boot-ring.r3 { inset: 44px; animation-delay: 0.9s; }
@keyframes bootPulse {
  0% { transform: scale(0.86); opacity: 0.2; }
  50% { opacity: 0.85; }
  100% { transform: scale(1.1); opacity: 0.2; }
}
.boot-scan {
  position: absolute; inset: 6px; border-radius: 50%;
  background: conic-gradient(from 0deg, transparent 0deg, rgba(64,158,255,0.02) 300deg, rgba(64,158,255,0.5) 350deg, rgba(140,200,255,0.85) 360deg);
  animation: bootSpin 1.5s linear infinite;
}
@keyframes bootSpin { to { transform: rotate(360deg); } }
.boot-cross { position: absolute; background: rgba(64,158,255,0.22); }
.boot-cross.x { left: 12px; right: 12px; top: 50%; height: 1px; }
.boot-cross.y { top: 12px; bottom: 12px; left: 50%; width: 1px; }
.boot-core {
  position: absolute; inset: 62px; border-radius: 50%;
  background: rgba(6,18,42,0.9); border: 1px solid rgba(64,158,255,0.5);
  display: flex; flex-direction: column; align-items: center; justify-content: center;
  box-shadow: inset 0 0 26px rgba(64,158,255,0.25), 0 0 30px rgba(64,158,255,0.18);
}
.boot-pct { font-size: 30px; font-weight: 500; color: #eaf4ff; font-variant-numeric: tabular-nums; letter-spacing: 1px; }
.boot-pct small { font-size: 13px; color: #7fb6f5; margin-left: 2px; }
.boot-core-label { font-size: 10px; color: #6f9ed6; letter-spacing: 2.4px; margin-top: 2px; }
.boot-step { font-size: 14px; color: #bcd7f7; letter-spacing: 3px; min-width: 220px; text-align: center; }
.boot-dots { color: #409eff; letter-spacing: 1px; }
.boot-bar { width: 220px; height: 3px; background: rgba(64,158,255,0.18); border-radius: 2px; margin-top: 18px; overflow: hidden; }
.boot-bar i { display: block; height: 100%; background: linear-gradient(90deg, #1a56db, #64b8ff); box-shadow: 0 0 10px #409eff; transition: width 0.1s linear; }
.boot-skip {
  margin-top: 22px; background: transparent; border: 1px solid rgba(127,182,245,0.35);
  color: #7fb6f5; border-radius: 14px; padding: 4px 16px; font-size: 12px; cursor: pointer;
  transition: all 0.25s;
}
.boot-skip:hover { border-color: #64b8ff; color: #d8ecff; background: rgba(64,158,255,0.12); }

.boot-reveal { position: relative; z-index: 2; text-align: center; }
.reveal-line {
  width: 0; height: 1px; margin: 0 auto;
  background: linear-gradient(90deg, transparent, #64b8ff, transparent);
  animation: revealLine 0.9s ease-out both;
}
@keyframes revealLine { from { width: 0; opacity: 0; } to { width: 320px; opacity: 1; } }
.reveal-text {
  font-size: clamp(32px, 8vw, 52px); font-weight: 500; letter-spacing: 10px;
  margin: 22px 0 12px;
  background: linear-gradient(100deg, #ffffff 0%, #8ecbff 35%, #ffffff 55%, #6fb4ff 80%, #ffffff 100%);
  background-size: 220% 100%;
  -webkit-background-clip: text; background-clip: text; color: transparent;
  animation: revealText 1s cubic-bezier(0.16, 1, 0.3, 1) both, revealShine 2.4s 0.8s linear infinite;
}
@keyframes revealText {
  0% { opacity: 0; filter: blur(14px); transform: scale(1.16); letter-spacing: 46px; }
  100% { opacity: 1; filter: blur(0); transform: scale(1); letter-spacing: 10px; }
}
@keyframes revealShine { to { background-position: -220% 0; } }
.reveal-sub { font-size: 13px; color: #7fa9db; letter-spacing: 5px; margin-bottom: 22px; }

.boot-fade-leave-active { transition: opacity 0.55s ease, transform 0.55s ease; }
.boot-fade-leave-to { opacity: 0; transform: scale(1.05); }

/* ============ 登录锁定全屏阻断页（蓝底白字） ============ */
.block-cover {
  position: fixed; inset: 0; z-index: 100;
  background: linear-gradient(160deg, #1467ff 0%, #0d5ceb 55%, #0a4fd6 100%);
  display: flex; flex-direction: column; align-items: center; justify-content: center;
  text-align: center; color: #fff; padding: 24px;
  user-select: none;
}
.block-icon { font-size: 54px; margin-bottom: 22px; filter: drop-shadow(0 4px 16px rgba(0,0,0,0.25)); }
.block-title {
  font-size: clamp(26px, 6vw, 44px); font-weight: 700; letter-spacing: 4px;
  line-height: 1.6; text-shadow: 0 3px 14px rgba(0,0,0,0.22);
}
.block-countdown {
  margin: 34px 0 10px; display: flex; flex-direction: column; align-items: center; gap: 8px;
}
.block-cd-time {
  font-family: monospace; font-variant-numeric: tabular-nums;
  font-size: clamp(44px, 10vw, 72px); font-weight: 700; letter-spacing: 6px;
  background: rgba(255,255,255,0.12); border: 1px solid rgba(255,255,255,0.3);
  border-radius: 14px; padding: 10px 34px;
  box-shadow: inset 0 0 24px rgba(255,255,255,0.08), 0 8px 28px rgba(0,0,0,0.18);
}

@media (max-width: 767px) {
  .login-header .el-icon { font-size: 36px !important; }
  .login-footer { font-size: 11px; line-height: 1.6; }
  .boot-radar { width: 150px; height: 150px; }
  .boot-core { inset: 48px; }
  .boot-pct { font-size: 24px; }
  .reveal-text { letter-spacing: 5px; }
  .boot-particle { display: none; }
}
</style>
