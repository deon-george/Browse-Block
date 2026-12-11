// Module 6 — isolated browser acceptance with inert loopback script requests.
const {chromium} = require(process.env.BB_PLAYWRIGHT || 'playwright');
const fs = require('node:fs/promises');
const path = require('node:path');
const http = require('node:http');
const assert = require('node:assert/strict');

(async () => {
  const root = await fs.mkdtemp(path.join(require('node:os').tmpdir(),'bb-mining-'));
  let browser, blockedRequests = 0;
  const server = http.createServer((req,res) => {
    if (req.url === '/blocked') blockedRequests++;
    res.setHeader('Content-Type',req.url === '/' ? 'text/html' : 'application/javascript');
    res.end(req.url === '/' ? '<title>Resource test</title><script src="/visible"></script>' : 'document.documentElement.dataset.loaded = "true";');
  });
  try {
    await new Promise((ok,fail)=>server.once('error',fail).listen(0,'127.0.0.1',ok));
    const origin = 'http://127.0.0.1:' + server.address().port;
    const ext = path.join(root,'extension');
    await fs.cp(path.join(__dirname,'../extension'),ext,{recursive:true});
    const manifestPath = path.join(ext,'manifest.json');
    const manifest = JSON.parse(await fs.readFile(manifestPath));
    delete manifest.key;
    await fs.writeFile(manifestPath,JSON.stringify(manifest));
    await fs.writeFile(path.join(ext,'modules/cryptojacking/rules.json'),JSON.stringify([
      {id:1,action:{type:'block'},condition:{resourceTypes:['script'],urlFilter:'|'+origin+'/blocked|'}}
    ]));
    browser = await chromium.launchPersistentContext(path.join(root,'profile'),{channel:'chromium',
      args:['--disable-extensions-except='+ext,'--load-extension='+ext]});
    const page = await browser.newPage();
    await page.goto(origin);
    await page.waitForFunction(()=>document.documentElement.dataset.loaded === 'true');
    await page.evaluate(() => {
      const resource = document.createElement('script');
      resource.src = '/blocked';
      document.body.append(resource);
    });
    const dialog = page.getByRole('dialog',{name:'BrowseBlock malicious content warning'});
    await dialog.waitFor();
    assert.equal(blockedRequests,0);
    const google = 'https://www.google.com/';
    await page.route(google,route=>route.fulfill({body:'Homepage fixture'}));
    await dialog.getByRole('button',{name:'സൈറ്റ് വിടുക'}).click();
    await page.waitForURL(google);
    assert.equal(blockedRequests,0);
  } finally {
    await browser?.close();
    server.close();
    await fs.rm(root,{recursive:true,force:true});
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
