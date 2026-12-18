// 网络管理 tab UI 截图验证：注入 JWT 免验证码登录
const { chromium } = require('playwright-core');
const fs = require('fs');

(async () => {
  const token = fs.readFileSync(process.env.TEMP + '/tok.txt', 'utf8').trim();
  const exe = 'C:/Program Files/Google/Chrome/Application/chrome.exe';
  const browser = await chromium.launch({ executablePath: exe, headless: true });
  const page = await browser.newPage({ viewport: { width: 1600, height: 900 } });
  await page.goto('http://192.168.100.3:8090/login');
  await page.evaluate(t => localStorage.setItem('audit_token', t), token);
  await page.goto('http://192.168.100.3:8090/settings');
  await page.waitForTimeout(2500);
  // 跳过启动动画（登录页才有）；点击「网络管理」tab
  const tab = page.locator('.el-tabs__item', { hasText: '网络管理' });
  await tab.first().click();
  await page.waitForTimeout(1500);
  await page.screenshot({ path: 'shots/网络管理-可信IP.png', fullPage: true });
  console.log('OK');
  await browser.close();
})().catch(e => { console.error('FAIL', e.message); process.exit(1); });
