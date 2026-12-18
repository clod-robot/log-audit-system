const fs = require('fs');
const { chromium } = require('playwright-core');

(async () => {
  const token = fs.readFileSync(process.env.TEMP + '/tok.txt', 'utf8').trim();
  const browser = await chromium.launch({ executablePath: 'C:/Program Files/Google/Chrome/Application/chrome.exe', headless: true });
  const page = await browser.newPage({ viewport: { width: 1600, height: 900 } });
  await page.goto('http://192.168.100.3:8090/login');
  await page.evaluate(t => localStorage.setItem('audit_token', t), token);
  await page.goto('http://192.168.100.3:8090/settings');
  await page.waitForTimeout(2500);
  await page.locator('.el-tabs__item', { hasText: '网络管理' }).first().click();
  await page.waitForTimeout(2000);
  await page.screenshot({ path: 'shots/网络管理-网卡诊断.png', fullPage: true });

  await page.goto('http://192.168.100.3:8090/logs');
  await page.waitForTimeout(2500);
  await page.screenshot({ path: 'shots/日志检索-时间语义.png', fullPage: false });
  console.log('OK');
  await browser.close();
})().catch(e => { console.error('FAIL', e.message); process.exit(1); });
