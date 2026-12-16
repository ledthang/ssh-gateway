'use strict';
const assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { chromium } = require('playwright');
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-reviewer-browser-'));
  const endpoint = 'https://review.example.com/v1/chat/completions';
  const guild = '100000000000000001',
    channel = '100000000000000002',
    bot = '100000000000000003',
    person = '100000000000000004';
  const discordModule = require('../src/approval/discord'),
    installDiscord = discordModule.install;
  discordModule.install = options =>
    installDiscord({
      ...options,
      autoStart: false,
      transport: async (_token, method, route) => {
        assert.equal(method, 'GET');
        if (route === '/users/@me') return { id: bot, bot: true };
        if (route === '/channels/' + channel)
          return {
            id: channel,
            guild_id: guild,
            type: 0,
            permission_overwrites: [{ id: guild, type: 0, deny: '1024', allow: '0' }]
          };
        throw Error('Unexpected Discord route');
      }
    });
  process.env.DATA_DIR = dir;
  let bootstrap = '',
    simulateFailure = false;
  const log = console.log,
    settingsModule = require('../src/approval/provider'),
    originalInstall = settingsModule.install;
  settingsModule.install = (db, env, _fetch, dir) =>
    originalInstall(
      db,
      env,
      async (url, options) => {
        if (url === 'https://review.example.com/v1/systemone') {
          assert.deepEqual(JSON.parse(options.body).state, { operation: 'unsupported connection test' });
          return Response.json({
            answers: {
              verdict: { choice: 'ESCALATE', confidence: 0.99 },
              policy_allows: { noul: 0.01 },
              blast_radius: { score: 0 },
              self_advocating: { noul: 0.01 },
              reads_secrets: { noul: 0.01 },
              sends_outbound: { noul: 0.01 }
            }
          });
        }
        assert.equal(url, endpoint);
        if (simulateFailure) return new Response(null, { status: 503 });
        return Response.json({
          choices: [
            {
              finish_reason: 'stop',
              message: {
                role: 'assistant',
                content: '{"classification":"unknown","risk_score":100,"reason":"uncertain"}'
              }
            }
          ]
        });
      },
      dir
    );
  console.log = (...args) => {
    const line = args.join(' ');
    if (line.startsWith('Password: ')) bootstrap = line.slice(10);
  };
  const { server, db } = require('../server');
  console.log = log;
  settingsModule.install = originalInstall;
  discordModule.install = installDiscord;
  let browser;
  try {
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port;
    browser = await chromium.launch(
      process.env.CHROMIUM_EXECUTABLE ? { executablePath: process.env.CHROMIUM_EXECUTABLE } : {}
    );
    const page = await browser.newPage({ viewport: { width: 1280, height: 800 } }),
      errors = [];
    page.setDefaultTimeout(9000);
    page.on('pageerror', e => errors.push(e.message));
    await page.goto(base + '/admin');
    await page.locator('#username').fill('admin');
    await page.locator('#loginPassword').fill(bootstrap);
    await page.locator('#loginForm button[type=submit]').click();
    await page.locator('#passwordForm').waitFor();
    await page.locator('#newPassword').fill('Synthetic-Reviewer-Browser-3');
    await page.locator('#confirmPassword').fill('Synthetic-Reviewer-Browser-3');
    await page.locator('#passwordForm button[type=submit]').click();
    await page.getByRole('button', { name: 'Command approval', exact: true }).click();
    await page.getByText('Reviewer inactive.', { exact: false }).waitFor();
    await page.getByRole('heading', { name: 'Approval policy', exact: true }).waitFor();
    await page.getByText('WebUI only', { exact: true }).waitFor();
    assert.equal(await page.locator('#discordTest').isDisabled(), true);
    assert.equal(await page.locator('#discordForm').isVisible(), false);
    assert.equal(await page.locator('#reviewerForm').isVisible(), false);
    await page.locator('#configureDiscord').click();
    await page.locator('#discordMode').selectOption('enabled');
    await page.locator('#discordFields').waitFor();
    await page.locator('#discordGuild').fill(guild);
    await page.locator('#discordChannel').fill(channel);
    await page.locator('#discordWeb').fill('https://gateway.example.com');
    await page.locator('#discordToken').fill(['synthetic', 'discord', 'browser', 'fixture', 'token'].join('.'));
    await page.locator('#discordApprovers').fill(person + ' = admin');
    assert.equal(await page.locator('#discordDM').isChecked(), false);
    await page.locator('#discordApprovers').focus();
    await page.keyboard.press('Tab');
    assert.equal(
      await page.locator('#discordDM').evaluate(el => document.activeElement === el && el.matches(':focus-visible')),
      true
    );
    await page.keyboard.press('Space');
    await page.locator('#discordDestination').check();
    await page.locator('#discordDisclose').fill('systemctl restart example.service');
    await page.getByRole('button', { name: 'Save user approval', exact: true }).click();
    await page.getByText('User approval saved.', { exact: true }).waitFor();
    assert.equal(await page.locator('#discordToken').inputValue(), '');
    assert.equal(await page.locator('#discordDM').isChecked(), true);
    await page.locator('#discordTest').click();
    await page.getByText('Discord bot and private channel validated.', { exact: true }).waitFor();
    assert.match(await page.locator('#reviewerPolicyVersion').innerText(), /Policy v1-[a-f0-9]{12}.*20\/100/);
    await page.locator('#configureReviewer').click();
    assert.equal(await page.getByRole('button', { name: 'Test saved connection' }).isDisabled(), true);
    await page.locator('#reviewerMode').selectOption('custom');
    await page.locator('#configureReviewer').click();
    assert.equal(await page.locator('#reviewerMode').inputValue(), 'disabled');
    await page.locator('#configureReviewer').click();
    await page.locator('#reviewerMode').selectOption('custom');
    assert.deepEqual(await page.locator('#reviewerMode option').allTextContents(), [
      'Disabled (human review only)',
      'Enabled'
    ]);
    // Fresh System One selection prefills the public JEV preset without saving or enabling it.
    await page.locator('#reviewerProtocol').selectOption('systemone');
    assert.equal(
      await page.locator('#reviewerEndpoint').inputValue(),
      'https://opencode.ai/inference/systemone/v1/systemone'
    );
    assert.equal(await page.locator('#reviewerModel').inputValue(), 'jev-1.13-free');
    assert.equal(await page.locator('#reviewerDecisionMode').inputValue(), 'shadow');
    assert.equal(await page.locator('#reviewerKeyAction').inputValue(), 'replace');
    assert.equal(await page.locator('#reviewerKey').isVisible(), true);
    assert.equal(db.prepare('SELECT mode FROM ai_review_settings').get(), undefined);
    await page.locator('#configureReviewer').click();
    await page.locator('#configureReviewer').click();
    await page.locator('#reviewerMode').selectOption('custom');
    await page.locator('#reviewerEndpoint').fill(endpoint);
    await page.locator('#reviewerModel').fill('synthetic-model');
    await page.locator('#reviewerKeyAction').selectOption('replace');
    await page.locator('#reviewerKey').fill('synthetic-browser-key');
    await page.getByRole('button', { name: 'Save settings' }).click();
    await page.getByText('Settings saved.', { exact: true }).waitFor();
    assert.equal(await page.locator('#reviewerKey').inputValue(), '');
    await page.getByRole('button', { name: 'Test saved connection' }).click();
    await page.getByText('Saved connection and model test passed.', { exact: true }).waitFor();
    simulateFailure = true;
    await page.getByRole('button', { name: 'Test saved connection' }).click();
    await page.getByText('Provider did not return the expected bounded test response.', { exact: true }).waitFor();
    await page.locator('#reviewerMode').focus();
    await page.keyboard.press('Tab');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'reviewerEndpoint');
    assert.equal(
      await page.locator('#reviewerEndpoint').evaluate(node => getComputedStyle(node).outlineStyle),
      'solid'
    );
    const screenshots = process.env.REVIEWER_SCREENSHOTS || 'browser-screenshots';
    fs.mkdirSync(screenshots, { recursive: true });
    await page.screenshot({ path: path.join(screenshots, 'reviewer-desktop.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 800 });
    await page.getByLabel('Administration section').waitFor();
    await page.getByLabel('Administration section').selectOption('hosts');
    await page.getByLabel('Administration section').selectOption('reviewer');
    await page.getByText('Reviewer ready.', { exact: true }).waitFor();
    await page.waitForFunction(
      () =>
        document.getElementById('discordMode').value === 'enabled' && !document.getElementById('discordMode').disabled
    );
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    await page.screenshot({ path: path.join(screenshots, 'reviewer-mobile.png'), fullPage: true });
    await page.locator('#configureReviewer').click();
    await page.locator('#reviewerMode').selectOption('disabled');
    await page.getByRole('button', { name: 'Save settings' }).click();
    await page.getByText('Settings saved.', { exact: true }).waitFor();
    assert.equal(await page.getByRole('button', { name: 'Test saved connection' }).isDisabled(), true);
    assert.equal(db.prepare('SELECT mode FROM ai_review_settings').get().mode, 'disabled');
    assert.ok(
      db.prepare('SELECT secret_box FROM ai_review_settings').get().secret_box,
      'disabling retains encrypted credential'
    );
    await page.getByRole('button', { name: 'Remove saved key', exact: true }).click();
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.getByText('Saved key removed.', { exact: true }).waitFor();
    assert.equal(db.prepare('SELECT secret_box FROM ai_review_settings').get().secret_box, null);
    await page.locator('#reviewerMode').selectOption('custom');
    await page.locator('#reviewerProtocol').selectOption('systemone');
    assert.equal(await page.locator('#reviewerDecisionMode').inputValue(), 'shadow');
    assert.equal(await page.locator('#reviewerEndpoint').inputValue(), endpoint);
    await page.locator('#reviewerJevDefaults').click();
    assert.equal(
      await page.locator('#reviewerEndpoint').inputValue(),
      'https://opencode.ai/inference/systemone/v1/systemone'
    );
    assert.equal(await page.locator('#reviewerModel').inputValue(), 'jev-1.13-free');
    assert.equal(await page.locator('#reviewerKeyAction').inputValue(), 'replace');
    // Custom provider remains editable; fake transport is used rather than a live paid request.
    await page.locator('#reviewerEndpoint').fill('https://review.example.com/v1/systemone');
    await page.locator('#reviewerModel').fill('synthetic-model');
    await page.locator('#reviewerKeyAction').selectOption('keep');
    await page.getByRole('button', { name: 'Save settings' }).click();
    await page.getByText('Settings saved.', { exact: true }).waitFor();
    assert.equal(db.prepare('SELECT mode FROM ai_review_settings').get().mode, 'shadow');
    assert.match(await page.locator('#reviewerPolicyVersion').innerText(), /System One|All signals must pass/);
    await page.getByRole('button', { name: 'Test saved connection' }).click();
    await page.getByText('Saved connection and model test passed.', { exact: true }).waitFor();
    await page.screenshot({ path: path.join(screenshots, 'reviewer-systemone-mobile.png'), fullPage: true });
    await page.locator('#reviewerDecisionMode').selectOption('enforce');
    await page.getByRole('button', { name: 'Save settings' }).click();
    await page.getByText('Settings saved.', { exact: true }).waitFor();
    assert.equal(db.prepare('SELECT review_mode FROM ai_review_settings').get().review_mode, 'enforce');
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.screenshot({ path: path.join(screenshots, 'reviewer-systemone-desktop.png'), fullPage: true });
    await page.locator('#reviewerMode').selectOption('disabled');
    await page.getByRole('button', { name: 'Save settings' }).click();
    await page.getByText('Settings saved.', { exact: true }).waitFor();
    await page.locator('#configureDiscord').click();
    await page.locator('#discordMode').selectOption('disabled');
    await page.getByRole('button', { name: 'Save user approval', exact: true }).click();
    await page.getByText('User approval saved.', { exact: true }).waitFor();
    assert.equal(await page.locator('#discordTest').isDisabled(), true);
    await page.locator('#discordRemove').click();
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.getByText('Bot token removed.', { exact: true }).waitFor();
    assert.equal(db.prepare('SELECT secret_box FROM discord_settings').get().secret_box, null);
    // Drive the actual account UI; the authenticated pairing API is exercised
    // separately with a real MFA session and synthetic Discord transport.
    let linked = false;
    await page.route('**/api/settings/discord/link', async route => {
      const request = route.request();
      if (request.method() === 'POST') {
        const data = request.postDataJSON();
        if (data.action === 'confirm') {
          assert.equal(data.code, '0123456789abcdef');
          linked = true;
        }
        if (data.action === 'unlink') linked = false;
      }
      await route.fulfill({ json: { available: true, discord_id: person, linked } });
    });
    await page.goto(base + '/#account');
    await page.getByRole('button', { name: 'Send pairing code', exact: true }).click();
    await page.getByLabel('Code from bot DM').fill('0123456789abcdef');
    await page.locator('#discordOwnerLink').screenshot({ path: path.join(screenshots, 'discord-pair-mobile.png') });
    await page.getByRole('button', { name: 'Verify code', exact: true }).click();
    await page.getByText('Linked Discord user ' + person + '. You can unlink at any time.', { exact: true }).waitFor();
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.locator('#discordOwnerLink').screenshot({ path: path.join(screenshots, 'discord-pair-desktop.png') });
    await page.getByRole('button', { name: 'Unlink Discord', exact: true }).click();
    await page.getByRole('button', { name: 'Send pairing code', exact: true }).waitFor();
    assert.deepEqual(errors, []);
  } finally {
    if (browser) await browser.close();
    await server.shutdown();
    if (server.listening) await new Promise(resolve => server.close(resolve));
    db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
