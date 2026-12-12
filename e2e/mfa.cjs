'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {chromium}=require('playwright');
const {createApplication}=require('../src/application'),{loadConfig}=require('../src/config'),{hashPassword}=require('../src/auth/identity'),{hotp}=require('../src/auth/mfa');
(async()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'gateway-mfa-e2e-'));process.env.REQUIRE_ADMIN_MFA='true';
 let app,browser;
 try{
  const log=console.log;console.log=()=>{};try{app=createApplication(loadConfig({DATA_DIR:dir}));}finally{console.log=log;}
  const password='Synthetic_Browser_MFA_fixture_1234';
  app.db.prepare("UPDATE web_users SET password=?,must_change=0 WHERE username='admin'").run(hashPassword(password));
  await new Promise(resolve=>app.server.listen(0,'127.0.0.1',resolve));
  const base='http://127.0.0.1:'+app.server.address().port;browser=await chromium.launch({headless:true});
  const page=await browser.newPage({viewport:{width:390,height:844}}),errors=[];page.on('pageerror',error=>errors.push(error.name));
  await page.goto(base);await page.locator('#loginForm').waitFor();
  await page.screenshot({path:'browser-screenshots/mfa-login-mobile.png',fullPage:true});
  await page.locator('#username').fill('admin');await page.locator('#loginPassword').fill(password);await page.locator('#loginForm button[type=submit]').click();
  await page.locator('#mfaStart').waitFor();
  await page.screenshot({path:'browser-screenshots/mfa-enrollment-mobile.png',fullPage:true});
  assert.equal((await page.request.get(base+'/api/state')).status(),403);
  await page.locator('#mfaPassword').fill(password);await page.locator('#mfaStart button').click();await page.locator('#mfaConfirm').waitFor();
  const encoded=await page.locator('#mfaSecret').inputValue();let value=0,bits=0,bytes=[];
  for(const char of encoded){value=(value<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);bits+=5;if(bits>=8){bytes.push((value>>>(bits-8))&255);bits-=8;}}
  const key=Buffer.from(bytes),otp=hotp(key,Math.floor(Date.now()/30000));key.fill(0);
  await page.locator('#mfaOtp').fill(otp);await page.locator('#mfaConfirm button').click();await page.locator('#mfaRecovery').waitFor();
  const recovery=(await page.locator('#mfaCodes').inputValue()).split('\n');assert.equal(recovery.length,8);
  await page.locator('#mfaRecovery a').click();await page.locator('#loginForm').waitFor();
  await page.locator('#username').fill('admin');await page.locator('#loginPassword').fill(password);await page.locator('#loginForm button[type=submit]').click();await page.locator('#authError').waitFor();
  await page.locator('#loginOtp').fill(recovery[0]);await page.locator('#loginForm button[type=submit]').click();await page.locator('#terminalArea').waitFor();await page.waitForFunction(()=>document.documentElement.classList.contains('gateway-authenticated'));
  assert.equal((await page.request.get(base+'/api/state')).status(),200);
  assert.equal(errors.length,0);
  console.log('MFA browser enrollment and recovery login passed.');
 }finally{if(browser)await browser.close();if(app)await app.close();fs.rmSync(dir,{recursive:true,force:true});}
})().catch(()=>{console.error('MFA browser regression failed; credential details withheld.');process.exitCode=1;});
