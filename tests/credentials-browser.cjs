// Module 3 — optional isolated Chromium fixture with synthetic credentials on loopback.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {chromium} = require(process.env.BB_PLAYWRIGHT || 'playwright');

async function main() {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'bb-credentials-'));
  let browser, requests = 0;
  const server = http.createServer((req, res) => {
    if (req.url === '/destination') {requests++;res.end('Synthetic fixture accepted');return;}
    res.setHeader('Content-Type','text/html');
    res.end('<title>GitHub Login</title><form method="post" action="/destination">' +
      '<input name="username" type="email"><input name="password" type="password">' +
      '<button type="submit">Sign in</button></form>');
  });
  try {
    await new Promise((resolve,reject)=>server.once('error',reject).listen(0,'127.0.0.1',resolve));
    const origin = 'http://127.0.0.1:' + server.address().port;
    const ext = path.join(temp,'extension');
    await fs.cp(path.join(__dirname,'../extension'),ext,{recursive:true});
    const manifest = path.join(ext,'manifest.json');
    const data = JSON.parse(await fs.readFile(manifest));
    delete data.key; // Isolate the fixture from the user's installation and its API origin.
    await fs.writeFile(manifest,JSON.stringify(data));
    browser = await chromium.launchPersistentContext(path.join(temp,'profile'),{
      channel:'chromium',args:['--disable-extensions-except='+ext,'--load-extension='+ext]
    });
    const worker = browser.serviceWorkers()[0] || await browser.waitForEvent('serviceworker');
    const page = await browser.newPage();
    await page.goto(origin);
    await page.locator('input[type=email]').fill('synthetic@example.test');
    await page.locator('input[type=password]').fill('fixture-only-password');
    await page.getByRole('button',{name:'Sign in'}).click();
    await page.getByRole('dialog',{name:'BrowseBlock credential warning'}).waitFor();
    assert.equal(requests,0);
    await page.getByRole('button',{name:'Submit anyway'}).click();
    await page.waitForURL(origin + '/destination');
    assert.equal(requests,1);
    const reports = await worker.evaluate(async()=>Object.values(await chrome.storage.local.get(null))
      .filter(item=>item.module===3));
    assert.ok(reports.some(item=>item.outcome==='Detected'));
    assert.ok(reports.some(item=>item.outcome==='Warning shown'));
    assert.ok(reports.some(item=>item.outcome==='Submitted anyway'));
    assert.ok(!JSON.stringify(reports).includes('synthetic@example.test'));
    assert.ok(!JSON.stringify(reports).includes('fixture-only-password'));
    console.log('Module 3 Chromium acceptance passed');
  } finally {
    await browser?.close();
    if (server.listening) await new Promise(resolve=>server.close(resolve));
    await fs.rm(temp,{recursive:true,force:true});
  }
}
main().catch(error=>{console.error(error);process.exitCode=1;});
