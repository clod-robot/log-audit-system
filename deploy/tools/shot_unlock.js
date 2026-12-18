// 验证「访问控制→用户管理」解锁按钮渲染
const { chromium } = require('playwright-core')
const fs = require('fs')
const path = require('path')

const BASE = 'http://192.168.100.3:8090'
const OUT = path.join(__dirname, 'shots')

;(async () => {
  const token = fs.readFileSync(process.env.TEMP + '/tok.txt', 'utf8').trim()
  const browser = await chromium.launch({
    channel: 'chrome',
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage']
  })
  const page = await browser.newPage({ viewport: { width: 1600, height: 900 } })
  await page.goto(BASE + '/login', { waitUntil: 'domcontentloaded' })
  await page.evaluate((t) => { localStorage.setItem('audit_token', t); localStorage.setItem('audit_last_username', 'admin') }, token)
  await page.goto(BASE + '/access', { waitUntil: 'domcontentloaded' })
  await page.waitForSelector('.el-table', { timeout: 20000 }).catch(() => {})
  await page.waitForTimeout(2000)
  await page.screenshot({ path: path.join(OUT, '用户管理-解锁按钮.png') })
  const btns = await page.$$eval('.el-table button', els => els.map(e => e.textContent.trim()))
  console.log('BUTTONS:', JSON.stringify([...new Set(btns)]))
  await browser.close()
})().catch(e => { console.error('ERR', e.message); process.exit(1) })
