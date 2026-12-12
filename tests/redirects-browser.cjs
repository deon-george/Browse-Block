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
    const previous = origin+'/previous';
    await page.goto(previous);
    await page.goto(origin+'/start');
    await page.waitForURL('chrome-extension://*/modules/redirect/blocked.html');
    await page.getByRole('heading',{name:'BrowseBlock · Malicious content'}).waitFor();
    await page.getByRole('button',{name:'Leave page'}).click();
    await page.waitForURL(previous);
    assert.equal(reached,false);
    // A new tab with no back entry falls back to Chrome's own start page.
    const [fresh] = await Promise.all([
      browser.waitForEvent('page'),
      worker.evaluate(url => chrome.tabs.create({url}), origin+'/start')
    ]);
    await fresh.waitForURL('chrome-extension://*/modules/redirect/blocked.html');
    await fresh.getByRole('button',{name:'Leave page'}).click();
    try {
      await fresh.waitForURL(url => /^chrome:\/\/new-?tab(?:-page(?:-third-party)?)?\/$/.test(url.href), {timeout:5000});
    } catch {
      assert.fail(`Expected Chrome's New Tab page, got ${fresh.url()}`);
    }
    assert.equal(reached,false);
    for(let i=0;i<50;i++){
      const blocked = await worker.evaluate(async()=>Object.values(await chrome.storage.local.get(null))
        .some(r=>r.module===4 && r.outcome==='Blocked'));
      if (blocked) return;
      await new Promise(ok=>setTimeout(ok,100));
    }
    assert.fail('Both warning exits worked without requesting the blocked URL, but no DNR confirmation was recorded');
  } finally {
    await browser?.close();
    server.close();
    await fs.rm(dir,{recursive:true,force:true});
  }
})().catch(e=>{console.error(e);process.exitCode=1;});
