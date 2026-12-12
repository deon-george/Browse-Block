// Module 2 — isolated Chromium acceptance test using only local, harmless resources.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {chromium} = require(process.env.BB_PLAYWRIGHT || 'playwright');

async function test() {
  const temp = await fs.mkdtemp(path.join(os.tmpdir(),'bb-xss-'));
  let context, hits = 0;
  const server = http.createServer((req,res) => {
    if (req.url === '/fixture.js') {
      hits++;
      res.writeHead(200, {'Content-Type':'application/javascript'});
      res.end('window.fixtureLoaded = true;');
    } else {
      res.writeHead(200, {'Content-Type':'text/html'});
      res.end('<title>BrowseBlock local test</title><script src="/fixture.js"></script>');
    }
  });
  try {
    await new Promise((resolve,reject) => server.once('error',reject).listen(0,'127.0.0.1',resolve));
    const origin = 'http://127.0.0.1:' + server.address().port;
    const ext = path.join(temp,'extension');
    await fs.cp(path.join(__dirname,'../extension'),ext,{recursive:true});
    const manifestPath = path.join(ext,'manifest.json');
    const manifest = JSON.parse(await fs.readFile(manifestPath));
    delete manifest.key; // Keep the fixture isolated from the user's reporting API.
    // Simulate an already-open tab that never received the new manifest alert script.
    manifest.content_scripts = manifest.content_scripts.filter(entry => !entry.js?.includes('alert-content.js'));
    await fs.writeFile(manifestPath,JSON.stringify(manifest));
    const rulePath = path.join(ext,manifest.declarative_net_request.rule_resources[0].path);
    const rules = JSON.parse(await fs.readFile(rulePath));
    rules[0].condition = {urlFilter:'|' + origin + '/fixture.js|',resourceTypes:['script']};
    await fs.writeFile(rulePath,JSON.stringify(rules));
    context = await chromium.launchPersistentContext(path.join(temp,'profile'),{
      channel:'chromium', args:['--disable-extensions-except='+ext,'--load-extension='+ext]
    });
    const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
    const page = await context.newPage();
    await page.goto(origin);
    assert.equal(hits,0);
    assert.equal(await page.evaluate(()=>window.fixtureLoaded),undefined);
    await page.evaluate(()=>{
      const script = document.createElement('script');
      script.textContent = 'function review(element) { element.innerHTML = location.search; }';
      document.body.append(script);
    });
    const dialog = page.locator('dialog[open]');
    await dialog.waitFor();
    const bounds = await dialog.boundingBox();
    assert.ok(bounds.x > 0 && bounds.x + bounds.width < (await page.evaluate(() => innerWidth)));
    assert.match(await dialog.innerText(), /Malicious content detected/);
    await page.getByRole('button',{name:'Continue on this page'}).click();
    await page.locator('[data-browseblock-alert]').waitFor();
    await assert.doesNotReject(async () => {
      for (let attempt=0; attempt<50; attempt++) {
        const outcomes = await worker.evaluate(async () => Object.values(await chrome.storage.local.get(null))
          .filter(report=>report.module===2).map(report=>report.outcome).sort());
        if (outcomes.length===2) { assert.deepEqual(outcomes,['Blocked','Warning shown']); return; }
        await new Promise(resolve=>setTimeout(resolve,100));
      }
      assert.fail('Expected one browser-confirmed block and one inline warning');
    });
    console.log('Module 2 Chromium acceptance passed');
  } finally {
    await context?.close();
    if (server.listening) await new Promise(resolve=>server.close(resolve));
    await fs.rm(temp,{recursive:true,force:true});
  }
}
test().catch(error=>{console.error(error.message);process.exitCode=1;});
