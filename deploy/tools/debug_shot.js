const fs = require('fs');
const { chromium } = require('playwright-core');

(async () => {
  const token = fs.readFileSync(process.env.TEMP + '/tok.txt', 'utf8').trim();
  const browser = await chromium.launch({ executablePath: 'C:/Program Files/Google/Chrome/Application/chrome.exe', headless: true });
  const page = await browser.newPage({ viewport: { width: 1600, height: 900 } });
  page.on('console', m => { if (m.type() === 'error') console.log('[console]', m.text().slice(0, 150)); });
  await page.goto('http://192.168.100.3:8090/login', { waitUntil: 'networkidle' });
  await page.evaluate(t => localStorage.setItem('audit_token', t), token);
  await page.goto('http://192.168.100.3:8090/settings', { waitUntil: 'networkidle' });
  await page.waitForTimeout(4000);
  console.log('URL:', page.url());
  const tabs = await page.locator('.el-tabs__item').allTextContents();
  console.log('TABS:', JSON.stringify(tabs));
  await page.screenshot({ path: 'shots/debug-settings.png' });
  await browser.close();
})().catch(e => { console.error('FAIL', e.message); process.exit(1); });
