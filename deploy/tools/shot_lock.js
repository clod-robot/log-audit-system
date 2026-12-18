/**
 * 截图验证登录锁定全屏阻断页：
 * 预置 audit_last_username=msgcheck1（后端已处于锁定态），打开 /login 应直接显示蓝底白字阻断页；
 * 再刷新一次验证阻断页仍存在（防刷新绕过）。
 */
const { chromium } = require('playwright-core')
const path = require('path')

const BASE = 'http://192.168.100.3:8090'
const CHROME = 'C:/Program Files/Google/Chrome/Application/chrome.exe'
const OUT = path.join(__dirname, 'shots')

;(async () => {
  const browser = await chromium.launch({ executablePath: CHROME, headless: true })
  const page = await browser.newPage({ viewport: { width: 1400, height: 800 } })
  await page.goto(BASE + '/login', { waitUntil: 'domcontentloaded' })
  await page.evaluate(() => localStorage.setItem('audit_last_username', 'msgcheck1'))
  await page.goto(BASE + '/login', { waitUntil: 'domcontentloaded' })
  await page.waitForTimeout(4000)
  const visible1 = await page.locator('.block-cover').count()
  await page.screenshot({ path: path.join(OUT, '登录锁定-全屏阻断.png') })
  // 刷新验证
  await page.reload({ waitUntil: 'domcontentloaded' })
  await page.waitForTimeout(4000)
  const visible2 = await page.locator('.block-cover').count()
  const cd = visible2 ? await page.locator('.block-cd-time').innerText() : '(无)'
  console.log('BLOCK_FIRST_LOAD:', visible1 > 0, '| AFTER_RELOAD:', visible2 > 0, '| COUNTDOWN:', cd)
  await browser.close()
})().catch(e => { console.error('ERR', e.message); process.exit(1) })
