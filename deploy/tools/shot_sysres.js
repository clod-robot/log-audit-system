/**
 * 截图验证 Dashboard 服务器资源卡片区（token 注入免验证码登录）
 */
const { chromium } = require('playwright-core')
const fs = require('fs')
const os = require('os')
const path = require('path')

const token = fs.readFileSync(path.join(os.tmpdir(), 'tok.txt'), 'utf8').trim()
const BASE = 'http://192.168.100.3:8090'
const CHROME = 'C:/Program Files/Google/Chrome/Application/chrome.exe'
const OUT = path.join(__dirname, 'shots')

;(async () => {
  const browser = await chromium.launch({ executablePath: CHROME, headless: true })
  const page = await browser.newPage({ viewport: { width: 1600, height: 900 } })
  await page.goto(BASE + '/login', { waitUntil: 'domcontentloaded' })
  // 跳过加载动画
  const skip = page.locator('text=跳过')
  if (await skip.count()) await skip.click({ timeout: 3000 }).catch(() => {})
  await page.waitForTimeout(1200)
  await page.evaluate((t) => {
    localStorage.setItem('audit_token', t)
  }, token)
  await page.goto(BASE + '/dashboard', { waitUntil: 'domcontentloaded' })
  // 等待 SSE system 数据到达（10s 采集 + 3s 推送）
  await page.waitForTimeout(9000)
  await page.screenshot({ path: path.join(OUT, 'Dashboard-服务器资源.png'), fullPage: false })
  // 滚动到系统资源面板
  const panel = page.locator('.sys-panel')
  if (await panel.count()) {
    await panel.scrollIntoViewIfNeeded()
    await page.waitForTimeout(600)
    await page.screenshot({ path: path.join(OUT, 'Dashboard-服务器资源-局部.png'), fullPage: false })
    const text = await panel.innerText()
    console.log('SYS_PANEL_TEXT:', text.replace(/\n+/g, ' | ').slice(0, 400))
  } else {
    console.log('SYS_PANEL_NOT_FOUND')
  }
  await browser.close()
})().catch(e => { console.error('ERR', e.message); process.exit(1) })
