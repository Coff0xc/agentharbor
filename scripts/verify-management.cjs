// Requires Playwright and an installed Edge browser. Reads credentials from a
// private local JSON file; prints status only. Makes one audited evidence read.
const fs = require('node:fs');
const net = require('node:net');
const { chromium } = require('playwright');
(async () => {
  const credentials = process.argv[2], screenshot = process.argv[3];
  if (!credentials) throw new Error('Provide a private JSON credentials file');
  const access = JSON.parse(fs.readFileSync(credentials, 'utf8'));
  if (new URL(access.url).protocol !== 'https:') throw new Error('HTTPS is required');
  const browser = await chromium.launch({channel:'msedge', headless:true});
  const page = await browser.newPage({viewport:{width:1440,height:1000}});
  const errors=[];
  page.on('pageerror', e=>errors.push(e.message));
  try {
    await page.goto(access.url,{waitUntil:'networkidle'});
    await page.locator('#username').fill(access.username);
    await page.locator('#password').fill(access.password);
    await page.locator('#access-login button[type=submit]').click();
    await page.locator('#token').waitFor({state:'visible'});
    await page.locator('#token').fill(access.token);
    await page.locator('#login-form button').click();
    await page.locator('#workspace').waitFor({state:'visible'});
    await page.locator('[data-tab=aidecoy]').click();
    await page.locator('#aidecoy-panel tbody tr').first().waitFor();
    const rows=await page.locator('#aidecoy-panel tbody tr').count();
    await page.locator('#aidecoy-panel tbody tr button').first().click();
    await page.locator('#aidecoy-panel pre').waitFor({state:'visible'});
    const evidence=JSON.parse(await page.locator('#aidecoy-panel pre').innerText());
    if (!evidence.event_id || !net.isIP(evidence.peer_ip)) throw new Error('incomplete_evidence');
    if (evidence.peer_ip.startsWith('172.30.') || evidence.peer_ip === '127.0.0.1') throw new Error('proxy_identity_recorded_as_client');
    await page.locator('[data-tab=overview]').click();
    if ((await page.locator('#aidecoy-panel pre').textContent()) !== '') throw new Error('evidence_not_cleared');
    await page.locator('[data-tab=aidecoy]').click();
    await page.locator('#aidecoy-panel tbody tr').first().waitFor();
    if (screenshot) await page.screenshot({path:screenshot,fullPage:true});
    await page.locator('#logout').click();
    if (await page.locator('#aidecoy-panel tbody tr').count()) throw new Error('rows_not_cleared');
    if(errors.length) throw new Error('javascript_errors');
    console.log(JSON.stringify({passed:true,rows,checks:['system_tls','outer_login','inner_token','ai_panel','evidence_read','forwarded_client_identity','tab_clear','logout_clear','no_js_errors']}));
  } finally {await browser.close();}
})().catch(()=>{console.error(JSON.stringify({passed:false,code:'management_acceptance_failed'}));process.exitCode=1;});
