// Module 4 — isolated loopback redirects with a synthetic DNR destination.
const {chromium} = require(process.env.BB_PLAYWRIGHT || 'playwright');
const fs = require('node:fs/promises');
const path = require('node:path');
const http = require('node:http');
const assert = require('node:assert/strict');

(async()=>{
  const dir = await fs.mkdtemp(path.join(require('node:os').tmpdir(),'bb-redirect-'));
  let browser, reached = false;
  const server = http.createServer((req,res)=>{
    if (req.url==='/blocked') reached=true;
    if (req.url==='/start') return res.writeHead(302,{Location:'/blocked'}).end();
    res.end('Fixture');
  });
  try {
    await new Promise((ok,fail)=>server.once('error',fail).listen(0,'127.0.0.1',ok));
    const origin = 'http://127.0.0.1:'+server.address().port;
    const ext = path.join(dir,'extension');
    await fs.cp(path.join(__dirname,'../extension'),ext,{recursive:true});
    const manifest = path.join(ext,'manifest.json');
    const data = JSON.parse(await fs.readFile(manifest));
    delete data.key;
    await fs.writeFile(manifest,JSON.stringify(data));
    await fs.writeFile(path.join(ext,'modules/redirect/rules.json'),JSON.stringify([
      {id:1,action:{type:'redirect',redirect:{extensionPath:'/modules/redirect/blocked.html'}},
        condition:{resourceTypes:['main_frame'],urlFilter:'|'+origin+'/blocked|'}}
    ]));
    browser = await chromium.launchPersistentContext(path.join(dir,'profile'),{channel:'chromium',
      args:['--disable-extensions-except='+ext,'--load-extension='+ext]});
    const worker = browser.serviceWorkers()[0] || await browser.waitForEvent('serviceworker');
    const page = await browser.newPage();
    await page.goto(origin+'/start');
    await page.waitForURL('chrome-extension://*/modules/redirect/blocked.html');
    await page.getByRole('heading',{name:'BrowseBlock · Malicious content'}).waitFor();
    for(let i=0;i<50;i++){
      const blocked = await worker.evaluate(async()=>Object.values(await chrome.storage.local.get(null))
        .some(r=>r.module===4 && r.outcome==='Blocked'));
      if (blocked) {
        const google = 'https://www.google.com/';
        await page.route(google, route => route.fulfill({body:'Google homepage fixture'}));
        await page.getByRole('link',{name:'Leave page'}).click();
        await page.waitForURL(google);
        assert.equal(reached,false);
        return;
      }
      await new Promise(ok=>setTimeout(ok,100));
    }
    assert.fail('No DNR confirmation');
  } finally {
    await browser?.close();
    server.close();
    await fs.rm(dir,{recursive:true,force:true});
  }
})().catch(e=>{console.error(e);process.exitCode=1;});
