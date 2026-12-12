// Module 3 — optional isolated Chromium fixture with synthetic credentials on loopback.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const {gunzipSync} = require('node:zlib');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
let chromium;
try {
  ({chromium} = require(process.env.BB_PLAYWRIGHT || 'playwright'));
} catch (error) {
  if (error.code !== 'MODULE_NOT_FOUND') throw error;
  console.error('Playwright is missing. Install Playwright and Chromium using the browser acceptance commands in README.md, then rerun this test.');
  process.exit(2);
}

async function main() {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'bb-credentials-'));
  const inspect = process.env.BB_INSPECT === '1';
  const listedHost = gunzipSync(await fs.readFile(path.join(__dirname,
    '../extension/modules/credentials/known_hosts/00.txt.gz'))).toString('utf8').split('\n')[0];
  let browser, requests = 0;
  const server = http.createServer((req, res) => {
    if (req.url === '/destination') {requests++;res.end('Synthetic fixture accepted');return;}
    res.setHeader('Content-Type','text/html');
    if (req.url === '/previous') {res.end('<title>Previous page</title>Previous page');return;}
    if (req.url === '/listed') {
      res.end('<title>Test login</title><form method="post" action="https://' + listedHost + '/collect">' +
        '<input name="username" type="email"><input name="password" type="password">' +
        '<button type="submit">Sign in</button></form>');
      return;
    }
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
      channel:'chromium',headless:!inspect,
      args:['--disable-extensions-except='+ext,'--load-extension='+ext]
    });
    const worker = browser.serviceWorkers()[0] || await browser.waitForEvent('serviceworker');
    const readReports = () => worker.evaluate(async()=>Object.values(await chrome.storage.local.get(null))
      .filter(item=>item.module===3));
    const waitForOutcomes = async expected => {
      for (let attempt=0; attempt<50; attempt++) {
        const reports = await readReports();
        if (expected.every(outcome=>reports.some(item=>item.outcome===outcome))) return reports;
        await new Promise(resolve=>setTimeout(resolve,100));
      }
      assert.fail('Expected Module 3 reports: ' + expected.join(', '));
    };
    const page = await browser.newPage();
    // The test must never contact an entry from the supplied phishing snapshot.
    await page.route('**/*', route => {
      const destination = new URL(route.request().url());
      return destination.hostname === '127.0.0.1' ? route.continue() : route.abort();
    });
    await page.goto(origin);
    await waitForOutcomes(['Detected']);
    const overlay = page.getByRole('dialog',{name:'BrowseBlock malicious content warning'});
    await overlay.waitFor();
    assert.match(await overlay.innerText(), /തുടരണമോ/);
    await overlay.getByRole('button',{name:'തുടരുക'}).click();
    await page.locator('input[type=email]').fill('synthetic@example.test');
    await page.locator('input[type=password]').fill('fixture-only-password');
    await page.getByRole('button',{name:'Sign in'}).click();
    const firstWarning = page.getByRole('dialog',{name:'BrowseBlock credential warning'});
    await firstWarning.waitFor();
    const warningBounds = await firstWarning.boundingBox();
    assert.ok(warningBounds.x > 0 && warningBounds.x + warningBounds.width <
      (await page.evaluate(() => innerWidth)));
    assert.match(await firstWarning.innerText(), /Malicious content detected/);
    await page.locator('[data-browseblock-alert]').waitFor();
    assert.equal(requests,0);
    if (inspect) {
      console.log('Paused at the credential warning. Inspect the Chromium window, then press Resume in Playwright Inspector.');
      await page.pause();
    }
    await page.getByRole('button',{name:'Submit anyway'}).click();
    await page.waitForURL(origin + '/destination');
    assert.equal(requests,1);
    const reports = await waitForOutcomes(['Detected','Warning shown','Submitted anyway']);
    assert.ok(reports.some(item=>item.outcome==='Detected'));
    assert.ok(reports.some(item=>item.outcome==='Warning shown'));
    assert.ok(reports.some(item=>item.outcome==='Submitted anyway'));
    assert.ok(!JSON.stringify(reports).includes('synthetic@example.test'));
    assert.ok(!JSON.stringify(reports).includes('fixture-only-password'));
    // The listed-host fixture never submits to the external hostname.
    const previous = origin + '/previous';
    await page.goto(previous);
    await page.goto(origin + '/listed');
    for (let attempt=0; attempt<50; attempt++) {
      const items = await readReports();
      if (items.some(item=>item.evidence?.destinationHost===listedHost && item.evidence.knownPhishing)) break;
      if (attempt===49) assert.fail('Expected the bundled list match before submission');
      await new Promise(resolve=>setTimeout(resolve,100));
    }
    await overlay.waitFor();
    await overlay.getByRole('button',{name:'തുടരുക'}).click();
    await page.locator('input[type=email]').fill('synthetic@example.test');
    await page.locator('input[type=password]').fill('fixture-only-password');
    await page.getByRole('button',{name:'Sign in'}).click();
    await page.getByRole('dialog',{name:'BrowseBlock credential warning'}).waitFor();
    await page.getByRole('button',{name:'Leave page'}).click();
    await page.waitForURL(previous);
    assert.equal(requests,1);
    const listedReports = await readReports();
    assert.ok(!JSON.stringify(listedReports).includes('fixture-only-password'));
    console.log('Module 3 Chromium acceptance passed');
  } finally {
    await browser?.close();
    if (server.listening) await new Promise(resolve=>server.close(resolve));
    await fs.rm(temp,{recursive:true,force:true});
  }
}
main().catch(error=>{console.error(error);process.exitCode=1;});
