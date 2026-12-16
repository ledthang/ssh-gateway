'use strict';
const assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { chromium } = require('playwright');
const { asUser } = require('../test/principal-fixture');
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-gateway-browser-'));
  process.env.DATA_DIR = dir;
  assert.ok(
    process.env.TEST_SSH_KEY && process.env.TEST_KNOWN_HOSTS && process.env.TEST_SSH_PORT,
    'isolated SSH fixture required'
  );
  process.env.SSH_KNOWN_HOSTS = process.env.TEST_KNOWN_HOSTS;
  let bootstrap = '';
  const log = console.log;
  console.log = (...args) => {
    const line = args.join(' ');
    if (line.startsWith('Password: ')) bootstrap = line.slice(10);
  };
  const { server, db, request } = require('../server');
  console.log = log;
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + server.address().port;
  let browser;
  try {
    browser = await chromium.launch({ headless: true });
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage(),
      errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.goto(base + '/');
    await page.waitForURL('**/login?next=%2F');
    await page.locator('#loginForm').waitFor({ state: 'visible' });
    assert.equal(await page.locator('link[rel=icon]').getAttribute('href'), '/favicon.svg');
    assert.equal((await page.request.get(base + '/favicon.svg')).headers()['content-type'], 'image/svg+xml');
    assert.equal(await page.locator('.version').innerText(), 'v' + require('../server').config.buildVersion);
    assert.equal(await page.locator('#terminalArea').count(), 0);
    fs.mkdirSync('browser-screenshots', { recursive: true });
    await page.screenshot({ path: 'browser-screenshots/login.png' });
    await page.locator('#username').fill('admin');
    await page.locator('#loginPassword').fill(bootstrap);
    await page.locator('#loginForm button[type=submit]').click();
    await page.locator('#passwordForm').waitFor({ state: 'visible' });
    assert.equal(await page.locator('#currentPassword').inputValue(), bootstrap);
    const second = await context.newPage();
    await second.goto(base + '/admin');
    await second.locator('#passwordForm').waitFor({ state: 'visible' });
    await second.reload();
    await second.locator('#passwordForm').waitFor({ state: 'visible' });
    await page.locator('#newPassword').fill('Browser_Test_New_Password_1234');
    await page.locator('#confirmPassword').fill('Different_Password_1234');
    await page.locator('#passwordForm button[type=submit]').click();
    await page.locator('#authError').waitFor({ state: 'visible' });
    assert.match(await page.locator('#authError').innerText(), /do not match/);
    await page.locator('#confirmPassword').fill('Browser_Test_New_Password_1234');
    await page.locator('#passwordForm button[type=submit]').click();
    await page.waitForURL(base + '/');
    await page.locator('#terminalArea').waitFor({ state: 'visible' });
    await page.screenshot({ path: 'browser-screenshots/workspace.png' });
    const area = await page.locator('#terminalArea').boundingBox();
    assert.ok(area.height > 600, 'terminal occupies the workspace height');
    assert.equal(await page.locator('#toggleFiles').isDisabled(), true);
    assert.equal(await page.locator('[data-pane=files]').isVisible(), false);
    await page.locator('.account-menu summary').click();
    await page.getByRole('button', { name: 'My account', exact: true }).click();
    await page.locator('[data-pane=account]').waitFor({ state: 'visible' });
    await page.locator('#keyEditorButton').click();
    assert.equal(
      await page.locator('#selfKeyForm input[name=scope][value="web:read"]').isChecked(),
      true,
      'default minimal scope must survive modal form reset'
    );
    await page.locator('#selfKeyForm input[name=scope][value="web:read"]').uncheck();
    await page.locator('#selfKeyForm input[name=scope][value="mcp:call"]').check();
    await page.locator('#keyEditor [data-close-editor]').click();
    await page.locator('#keyEditorButton').click();
    assert.equal(await page.locator('#selfKeyForm input[name=scope][value="web:read"]').isChecked(), true);
    assert.equal(
      await page.locator('#selfKeyForm input[name=scope][value="mcp:call"]').isChecked(),
      false,
      'reopened editor must not retain elevated scope selection'
    );
    await page.locator('#selfKeyForm input[name=name]').fill('browser-fixture');
    await page.locator('#selfKeyForm button[type=submit]').click();
    await page.getByRole('textbox', { name: 'One-time credential', exact: true }).waitFor();
    assert.match(await page.getByRole('textbox', { name: 'One-time credential', exact: true }).inputValue(), /^sgk_/);
    await page.getByRole('button', { name: 'Done', exact: true }).click();
    await page.locator('#myKeys').getByText('browser-fixture', { exact: true }).waitFor();
    await page.locator('.account-menu summary').click();
    await page.locator('#adminLink').click();
    await page.waitForURL('**/admin');
    await page.getByRole('button', { name: 'Hosts', exact: true }).waitFor({ state: 'visible' });
    assert.equal(
      await page
        .locator('.nav-group')
        .filter({ has: page.getByRole('heading', { name: 'Settings', exact: true }) })
        .getByRole('button', { name: 'Command approval', exact: true })
        .count(),
      1
    );
    assert.equal(await page.locator('#hostForm').isVisible(), false);
    await page.getByRole('button', { name: 'Add host', exact: true }).click();
    await page.locator('#hostForm').waitFor();
    await page.locator('#hostForm input[name=name]').fill('example-host');
    await page.locator('#hostForm input[name=address]').fill('127.0.0.1');
    await page.locator('#hostForm input[name=port]').fill(process.env.TEST_SSH_PORT);
    await page.locator('#hostForm input[name=folder]').fill('Example group');
    await page.locator('#hostForm button').click();
    await page.locator('#identityForm').waitFor();
    await page.waitForFunction(() => !!document.querySelector('#identityForm select[name=host_id]')?.value);
    await page.locator('#identityForm input[name=username]').fill('testoperator');
    await page.locator('#addIdentity').click();
    await page.locator('#sshSetup').waitFor();
    const command = await page.locator('#installCommand').inputValue();
    assert.match(command, /ssh-ed25519 /);
    assert.doesNotMatch(command, /PRIVATE KEY/);
    await page.evaluate(() =>
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: {
          writeText: async value => {
            window.fixtureClipboard = value;
          }
        }
      })
    );
    await page.locator('#copyVerifyHost').click();
    await page.locator('#setupStatus').getByText('Copied.', { exact: true }).waitFor();
    assert.equal(
      await page.evaluate(() => window.fixtureClipboard),
      'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub'
    );
    await page.evaluate(() => {
      delete navigator.clipboard;
      delete window.fixtureClipboard;
    });
    await page.screenshot({ path: 'browser-screenshots/verify-host-key.png' });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: 'browser-screenshots/verify-host-key-narrow.png' });
    await page.setViewportSize({ width: 1440, height: 900 });
    const draft = db.prepare('SELECT i.id,i.enabled,i.key_path FROM identities i').get();
    assert.equal(draft.enabled, 0);
    assert.equal(fs.statSync(draft.key_path).mode & 0o777, 0o600);
    assert.equal(fs.readFileSync(draft.key_path).subarray(0, 7).toString(), 'SGKEY1\0');
    await page.locator('#scanHost').click();
    await page.waitForFunction(() => document.getElementById('scanResult').textContent.includes('SHA256:'));
    const known = fs
      .readFileSync(process.env.TEST_KNOWN_HOSTS, 'utf8')
      .split(/\r?\n/)
      .find(l => l.includes(' ssh-rsa '))
      .split(/\s+/)[2];
    const fingerprint =
      'SHA256:' +
      require('node:crypto')
        .createHash('sha256')
        .update(Buffer.from(known, 'base64'))
        .digest('base64')
        .replace(/=+$/, '');
    await page.locator('#hostFingerprint').fill('SHA256:' + 'A'.repeat(43));
    await page.locator('#pinHost').click();
    await page
      .locator('#setupStatus')
      .getByText(/does not match/)
      .waitFor();
    await page.locator('#hostFingerprint').fill(fingerprint);
    await page.locator('#pinHost').click();
    await page.locator('#pinDone').waitFor();
    await page.locator('#testSSH').click();
    await page
      .locator('#setupStatus')
      .getByText(/authentication failed/)
      .waitFor();
    assert.equal(await page.locator('#activateSSH').isDisabled(), true);
    require('node:child_process').execFileSync(
      '/usr/bin/ssh',
      [
        '-F',
        '/dev/null',
        '-o',
        'StrictHostKeyChecking=yes',
        '-o',
        'UserKnownHostsFile=' + process.env.TEST_KNOWN_HOSTS,
        '-o',
        'IdentitiesOnly=yes',
        '-i',
        process.env.TEST_SSH_KEY,
        '-p',
        process.env.TEST_SSH_PORT,
        'testoperator@127.0.0.1',
        command
      ],
      { timeout: 15000, stdio: 'ignore' }
    );
    await page.locator('#testSSH').click();
    await page
      .locator('#setupStatus')
      .getByText(/Connection test passed/)
      .waitFor();
    assert.equal(await page.locator('#notice').innerText(), '');
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: 'browser-screenshots/ssh-onboarding.png', fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: 'browser-screenshots/ssh-onboarding-narrow.png', fullPage: true });
    const layout = await page.evaluate(() => ({
      width: window.innerWidth,
      scrollWidth: document.documentElement.scrollWidth,
      overflow: [...document.querySelectorAll('#sshSetup, #sshSetup *')]
        .filter(el => el.getBoundingClientRect().right > window.innerWidth + 2)
        .map(el => ({ tag: el.tagName, id: el.id, right: Math.round(el.getBoundingClientRect().right) }))
    }));
    assert.ok(layout.scrollWidth <= layout.width + 2, 'Onboarding overflow: ' + JSON.stringify(layout));
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.locator('#activateSSH').click();
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.locator('#sshSetup').waitFor({ state: 'hidden' });
    await page.getByText('SSH account activated.', { exact: false }).waitFor();
    assert.equal(db.prepare('SELECT enabled FROM identities WHERE id=?').get(draft.id).enabled, 1);
    // Rotate only after authenticating with the new key. Until then the original
    // key remains usable and the database points to it.
    await page.getByRole('button', { name: 'Manage example-host / testoperator', exact: true }).click();
    await page.getByRole('button', { name: 'Rotate key', exact: true }).click();
    await page.locator('#sshSetup').waitFor();
    const replacement = await page.locator('#installCommand').inputValue();
    assert.notEqual(replacement, command);
    assert.equal(db.prepare('SELECT key_path FROM identities WHERE id=?').get(draft.id).key_path, draft.key_path);
    await page.locator('#testSSH').click();
    await page
      .locator('#setupStatus')
      .getByText(/authentication failed/)
      .waitFor();
    assert.equal(await page.locator('#activateSSH').isDisabled(), true);
    assert.equal(fs.existsSync(draft.key_path), true);
    require('node:child_process').execFileSync(
      '/usr/bin/ssh',
      [
        '-F',
        '/dev/null',
        '-o',
        'StrictHostKeyChecking=yes',
        '-o',
        'UserKnownHostsFile=' + process.env.TEST_KNOWN_HOSTS,
        '-o',
        'IdentitiesOnly=yes',
        '-i',
        process.env.TEST_SSH_KEY,
        '-p',
        process.env.TEST_SSH_PORT,
        'testoperator@127.0.0.1',
        replacement
      ],
      { timeout: 15000, stdio: 'ignore' }
    );
    await page.locator('#testSSH').click();
    await page
      .locator('#setupStatus')
      .getByText(/Connection test passed/)
      .waitFor();
    await page.locator('#activateSSH').click();
    await page.getByRole('textbox', { name: 'SSH public key', exact: true }).waitFor();
    assert.match(
      await page.getByRole('textbox', { name: 'SSH public key', exact: true }).inputValue(),
      /^ssh-ed25519 /
    );
    await page.getByRole('button', { name: 'Done', exact: true }).click();
    const rotated = db.prepare('SELECT key_path FROM identities WHERE id=?').get(draft.id).key_path;
    assert.notEqual(rotated, draft.key_path);
    assert.equal(fs.existsSync(draft.key_path), false);
    assert.equal(fs.statSync(rotated).mode & 0o777, 0o600);
    await page.screenshot({ path: 'browser-screenshots/ssh-accounts.png', fullPage: true });
    await page.getByRole('button', { name: 'All hosts', exact: true }).click();
    await page.locator('#resourceSearch').fill('no-match-fixture');
    assert.equal(await page.locator('#tables section:not([hidden]) tr[data-search]:visible').count(), 0);
    await page.locator('#resourceSearch').fill('example-host');
    assert.equal(await page.locator('#tables section:not([hidden]) tr[data-search]:visible').count(), 1);
    await page.locator('#resourceSearch').clear();
    await page.screenshot({ path: 'browser-screenshots/hosts.png', fullPage: true });
    await page.locator('[data-admin-view=users]').click();
    assert.equal(await page.locator('#userForm').isVisible(), false);
    assert.equal(await page.locator('#hostForm').isVisible(), false);
    await page.getByRole('button', { name: 'Create user', exact: true }).click();
    await page.locator('#userForm').waitFor();
    assert.deepEqual(await page.locator('#userForm select[name=account_type] option').allTextContents(), [
      'User',
      'Service account',
      'Administrator'
    ]);
    await page.locator('#userForm input[name=username]').fill('fixture-service');
    await page.locator('#userForm select[name=account_type]').selectOption('service');
    await page.locator('#userForm button').click();
    await page.locator('#userList').getByText('fixture-service', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Groups', exact: true }).click();
    await page.getByRole('button', { name: 'Create group', exact: true }).click();
    await page.locator('#groupForm input[name=name]').fill('fixture-team');
    await page.locator('#groupForm button').click();
    await page.locator('#groupsList').getByRole('button', { name: 'fixture-team', exact: true }).click();
    await page.getByRole('button', { name: 'Add member', exact: true }).click();
    const serviceId = db.prepare("SELECT id FROM web_users WHERE username='fixture-service'").get().id;
    await page.locator('#membershipForm select[name=user_id]').selectOption(String(serviceId));
    await page.locator('#membershipForm button').click();
    await page.locator('#memberRows').getByRole('button', { name: 'fixture-service', exact: true }).waitFor();
    await page.getByRole('button', { name: 'Permissions', exact: true }).click();
    assert.equal(await page.getByRole('button', { name: 'Grant SSH access' }).count(), 0);
    const sharing = await context.newPage();
    await sharing.goto(base + '/');
    await sharing.getByRole('button', { name: 'Host Settings for example-host', exact: true }).click();
    await sharing.locator('#shareEditor summary').click();
    await sharing.locator('#shareRecipient').selectOption({ label: 'fixture-team (group)' });
    for (const box of await sharing.locator('#hostShareForm input[type=checkbox]').all()) await box.check();
    await sharing.getByRole('button', { name: 'Save share', exact: true }).click();
    await sharing.getByRole('button', { name: 'Revoke share for fixture-team', exact: true }).waitFor();
    await sharing.close();
    await page.reload();
    await page.locator('#permissionRows').getByText('example-host / testoperator', { exact: true }).waitFor();
    await page
      .locator('#permissionRows')
      .getByText('Terminal, Read files, Write files, MCP', { exact: true })
      .waitFor();
    await page.screenshot({ path: 'browser-screenshots/group-access.png', fullPage: true });
    await page.locator('[data-admin-view=users]').click();
    await page.locator('#userList').getByRole('button', { name: 'fixture-service', exact: true }).click();
    await page.locator('#userOverview').getByText('Service account', { exact: true }).waitFor();
    assert.equal(await page.getByRole('button', { name: 'Legacy keys', exact: true }).count(), 0);
    await page.screenshot({ path: 'browser-screenshots/user-overview.png', fullPage: true });
    await page.getByRole('button', { name: 'API keys', exact: true }).click();
    await page.getByRole('button', { name: 'Create API key', exact: true }).click();
    await page.locator('#apiKeyForm input[name=name]').fill('fixture-key');
    await page.locator('#apiKeyForm input[value="mcp:call"]').check();
    await page.locator('#apiKeyForm button').click();
    await page.getByRole('button', { name: 'Done', exact: true }).click();
    await page.locator('#keysList').getByText('fixture-key', { exact: true }).waitFor();
    await page.locator('#operationTabs').getByRole('button', { name: 'Access', exact: true }).click();
    await page.locator('#permissionRows').getByText('fixture-team', { exact: true }).waitFor();
    await page.locator('#keyPermissions').getByText('example-host / testoperator', { exact: true }).waitFor();
    assert.equal(db.prepare('SELECT COUNT(*) n FROM grants').get().n, 0, 'no duplicate key grant');
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_permissions').get().n, 1);
    await page.locator('#keyPermissions').getByRole('button', { name: 'Create lease', exact: true }).click();
    await page.locator('#leaseForm').waitFor();
    assert.equal(await page.locator('#leaseForm select[name=agent_id]').isDisabled(), true);
    assert.equal(await page.locator('#leaseForm select[name=identity_id]').isDisabled(), true);
    await page.locator('#leaseForm button').click();
    await page.locator('#keyLeases').getByText('example-host / testoperator', { exact: true }).waitFor();
    assert.equal(db.prepare('SELECT COUNT(*) n FROM leases WHERE revoked=0').get().n, 1);
    await page.screenshot({ path: 'browser-screenshots/user-permissions.png', fullPage: true });
    // Exercise distinct shares and server-reported lease eligibility without changing SSH grants.
    await page.evaluate(async () => {
      const { adminState: s } = await import('/assets/admin/state.mjs');
      const { renderAccess } = await import('/assets/admin/accounts.mjs');
      const { refreshChoices } = await import('/assets/admin/choices.mjs');
      const previous = { ...s };
      window.restoreAccessFixture = () => {
        Object.assign(s, previous);
        refreshChoices();
        renderAccess();
      };
      const identities = ['alpha', 'beta', 'standing', 'unavailable', 'other-key'].map((username, i) => ({
        id: i + 1,
        host_id: 1,
        username
      }));
      const grants = ['temporary', 'temporary', 'standing', 'denied', 'temporary'].map((mode, i) => ({
        agent_id: i === 4 ? 2 : 1,
        identity_id: i + 1,
        mode,
        effective_mode: mode
      }));
      Object.assign(s, {
        adminView: 'users',
        detailTab: 'permissions',
        selectedUserId: 1,
        selectedGroupId: null,
        identitiesLoaded: true,
        latestUsers: [{ id: 1, username: 'operator', enabled: true, role: 'user' }],
        latestMembers: [{ user_id: 1, group_id: 1 }],
        latestGroups: [{ id: 1, name: 'Operations' }],
        latestGrants: [
          { subject_type: 'user', subject_id: 1, identity_id: 1, capabilities: 2 },
          { subject_type: 'group', subject_id: 1, identity_id: 1, capabilities: 9 }
        ],
        latestState: {
          ...s.latestState,
          hosts: [{ id: 1, name: 'Example', enabled: true }],
          identities,
          grants,
          leases: [],
          agents: [
            {
              id: 1,
              key_id: 1,
              user_id: 1,
              enabled: true,
              key_name: 'Example key',
              owner_name: 'operator',
              key_expires: Date.now() + 60000
            }
          ]
        }
      });
      refreshChoices();
      renderAccess();
    });
    const shares = page.locator('#permissionRows tr');
    assert.equal(await shares.filter({ hasText: 'Direct' }).locator('td').last().innerText(), 'Read files');
    assert.equal(await shares.filter({ hasText: 'Operations' }).locator('td').last().innerText(), 'Terminal, MCP');
    const leaseAccounts = page.locator('#leaseForm select[name=identity_id]');
    const leaseOptions = () => leaseAccounts.evaluate(el => Array.from(el.options, o => o.value).filter(Boolean));
    await page.evaluate(async () => {
      (await import('/assets/admin/editors.mjs')).openEditor('leaseForm', { agent_id: 1 });
    });
    assert.deepEqual(await leaseOptions(), ['1', '2']);
    await page.locator('#editorClose').click();
    await page
      .locator('#keyPermissions tr')
      .filter({ hasText: 'beta' })
      .getByRole('button', { name: 'Create lease' })
      .click();
    assert.deepEqual(await leaseOptions(), ['2']);
    assert.ok(await leaseAccounts.isDisabled());
    await page.route(
      '**/api/leases',
      route => route.fulfill({ status: 403, json: { error: 'Temporary grant required' } }),
      { times: 1 }
    );
    await page.locator('#leaseForm button').click();
    await page.locator('#editorError').filter({ hasText: 'Refresh and select' }).waitFor();
    await page.locator('#editorClose').click();
    await page.evaluate(() => {
      window.restoreAccessFixture();
      delete window.restoreAccessFixture;
    });
    // Exercise the real command runner with the encrypted, rotated SSH identity.
    const agentId = db
      .prepare("SELECT agent_id FROM web_keys WHERE user_id=? AND name='fixture-key'")
      .get(serviceId).agent_id;
    // A long synthetic classifier payload must not squeeze the actor/time columns.
    const fixturePayload = JSON.stringify({
      job: 'fixture-review-job',
      protocol: 'systemone',
      model: 'fixture-reviewer',
      mode: 'shadow',
      would_approve: true,
      latency_ms: 640,
      signals: { verdict: 'APPROVE' },
      fixture: 'x'.repeat(1500)
    });
    const insertAudit = db.prepare('INSERT INTO audit(ts,actor,action,target) VALUES(?,?,?,?)');
    const classifierId = Number(
      insertAudit.run(Date.now(), 'ai-reviewer', 'approval.classifier', fixturePayload).lastInsertRowid
    );
    const userAuditId = Number(
      insertAudit.run(Date.now(), 'user:' + serviceId, 'fixture.user', 'Example action').lastInsertRowid
    );
    const agentAuditId = Number(
      insertAudit.run(Date.now(), 'agent:' + agentId, 'fixture.agent', 'Example action').lastInsertRowid
    );
    const missingAuditId = Number(
      insertAudit.run(Date.now(), 'user:99999999', 'fixture.missing', 'Example action').lastInsertRowid
    );
    await page.locator('[data-admin-view=audit]').click();
    await page.locator('#refresh').click();
    const eventButton = page.getByRole('button', {
      name: 'View audit event ' + classifierId + ': Classifier review',
      exact: true
    });
    await eventButton.waitFor();
    const auditRow = id =>
      page
        .locator('#activityTable tr')
        .filter({ has: page.getByRole('button', { name: new RegExp('^View audit event ' + id + ':') }) });
    assert.match(await auditRow(userAuditId).innerText(), /fixture-service/);
    assert.match(await auditRow(agentAuditId).innerText(), /fixture-service \/ fixture-key/);
    assert.match(await auditRow(missingAuditId).innerText(), /user:99999999/);
    assert.match(await auditRow(classifierId).innerText(), /fixture-reviewer.*Shadow.*APPROVE.*Would approve.*640 ms/);
    assert.equal((await auditRow(classifierId).innerText()).includes('x'.repeat(100)), false);
    const widths = await page
      .locator('#activityTable th')
      .evaluateAll(cols => cols.map(c => c.getBoundingClientRect().width));
    assert.ok(
      widths.slice(0, 3).every(w => w >= 150),
      'audit identity/time columns must remain readable'
    );
    await page.locator('#resourceSearch').fill('fixture-review-job');
    assert.equal(await page.locator('#activityTable tr[data-search]:visible').count(), 1);
    await page.locator('#resourceSearch').clear();
    await page.screenshot({ path: 'browser-screenshots/audit.png', fullPage: true });
    await eventButton.press('Enter');
    const auditDetail = page.getByRole('textbox', { name: 'Audit event details', exact: true });
    await auditDetail.waitFor();
    const recorded = JSON.parse(await auditDetail.inputValue());
    assert.equal(recorded.actor, 'ai-reviewer');
    assert.equal(recorded.target, fixturePayload);
    assert.equal(recorded.parsed_target.would_approve, true);
    assert.equal(db.prepare('SELECT target FROM audit WHERE id=?').get(classifierId).target, fixturePayload);
    await page.screenshot({ path: 'browser-screenshots/audit-detail.png' });
    await page.getByRole('button', { name: 'Done', exact: true }).click();
    await page.setViewportSize({ width: 390, height: 844 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 2), 'audit page overflow');
    await page.screenshot({ path: 'browser-screenshots/audit-narrow.png', fullPage: true });
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.locator('[data-admin-view=users]').click();
    await page.locator('#userList').getByRole('button', { name: 'fixture-service', exact: true }).click();
    await page.locator('#operationTabs').getByRole('button', { name: 'Access', exact: true }).click();
    await page.locator('#keyPermissions').getByRole('button', { name: 'Change mode', exact: true }).waitFor();
    const job = request(agentId, draft.id, 'id');
    assert.notEqual(job.status, 'pending_approval');
    let commandResult;
    for (let n = 0; n < 100; n++) {
      commandResult = db.prepare('SELECT status,stdout FROM jobs WHERE id=?').get(job.job_id);
      if (!['queued', 'running', 'cancelling'].includes(commandResult.status)) break;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.equal(commandResult.status, 'completed');
    assert.match(commandResult.stdout, /uid=/);
    await page.locator('#keyPermissions').getByRole('button', { name: 'Change mode', exact: true }).click();
    const policyCopy = await page.locator('#editorDescription').innerText();
    assert.match(policyCopy, /current host owner must independently approve each command once/);
    assert.match(policyCopy, /unavailable for root/);
    await page.locator('#grantForm select[name=mode]').selectOption('standing');
    await page.locator('#grantForm button').click();
    await page
      .locator('#keyPermissions')
      .getByText('Standing · approval required for each command', { exact: true })
      .waitFor();
    assert.equal(db.prepare("SELECT COUNT(*) n FROM grants WHERE mode='standing' AND enabled=0").get().n, 1);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM leases WHERE revoked=0').get().n, 0);
    await page.screenshot({ path: 'browser-screenshots/standing-access.png', fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: 'browser-screenshots/standing-access-narrow.png', fullPage: true });
    assert.ok(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 2),
      'standing access page overflow'
    );
    await page.setViewportSize({ width: 1440, height: 900 });
    // Standing has a single contextual action; denying a key does not remove account access.
    await page.locator('#keyPermissions').getByRole('button', { name: 'Change mode', exact: true }).click();
    await page.locator('#grantForm select[name=mode]').selectOption('denied');
    await page.locator('#grantForm button').click();
    await page.locator('#keyPermissions').getByText('Denied', { exact: true }).waitFor();
    assert.equal(db.prepare("SELECT COUNT(*) n FROM grants WHERE mode='denied'").get().n, 1);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_permissions').get().n, 1);
    await page.getByRole('button', { name: 'Overview', exact: true }).click();
    await page.locator('#userMemberships').getByRole('button', { name: 'Remove', exact: true }).click();
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.locator('#userMemberships').getByText('No entries', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Access', exact: true }).click();
    await page.locator('#permissionRows').getByText('No entries', { exact: true }).waitFor();
    await page.locator('#keyPermissions').getByText('No entries', { exact: true }).waitFor();
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_members').get().n, 0);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM web_permissions').get().n, 1, 'group retains its own assignment');
    await page.locator('[data-admin-view=users]').click();
    await page.screenshot({ path: 'browser-screenshots/users.png', fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: 'browser-screenshots/narrow.png', fullPage: true });
    assert.ok(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 2),
      'no horizontal page overflow'
    );
    await page.setViewportSize({ width: 1440, height: 900 });
    assert.deepEqual(errors, []);
    // Explicit administrator assignment; ownership itself never grants shell access.
    db.prepare("INSERT INTO web_permissions(identity_id,subject_type,subject_id) VALUES(?,'user',1)").run(draft.id);
    await page.goto(base + '/');
    await page.locator('#hostList .identity').waitFor();
    await page.getByRole('button', { name: 'Host Settings for example-host', exact: true }).click();
    await page.waitForFunction(() => document.getElementById('hostSettingsOwner').textContent === 'Owner: admin');
    await page.locator('#shareEditor summary').click();
    await page.locator('#shareRecipient').selectOption('user:' + serviceId);
    await page.locator('#hostShareForm input[value="sftp:read"]').check();
    await page.getByRole('button', { name: 'Save share', exact: true }).click();
    await page.locator('#hostSettingsStatus').getByText('Sharing updated.').waitFor();
    assert.equal(
      db
        .prepare(
          "SELECT capabilities FROM web_permissions WHERE identity_id=? AND subject_type='user' AND subject_id=?"
        )
        .get(draft.id, serviceId).capabilities,
      2
    );
    assert.equal(await page.locator('#shareRecipient').inputValue(), 'user:' + serviceId);
    await page.screenshot({ path: 'browser-screenshots/host-settings.png' });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: 'browser-screenshots/host-settings-narrow.png' });
    assert.ok(
      await page.locator('#hostSettings').evaluate(el => el.scrollWidth <= el.clientWidth + 2),
      'host settings overflow'
    );
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.getByRole('button', { name: 'Revoke share for fixture-service', exact: true }).click();
    const revoked = page.waitForResponse(response => {
      const request = response.request();
      if (request.method() !== 'POST' || new URL(response.url()).pathname !== '/api/hosts/share') return false;
      const body = request.postDataJSON();
      return (
        body.enabled === false &&
        body.identity_id === draft.id &&
        body.subject_type === 'user' &&
        body.subject_id === serviceId
      );
    });
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    assert.ok((await revoked).ok(), 'share revocation must succeed');
    await page
      .locator('#hostShareRows button[aria-label="Revoke share for fixture-service"]')
      .waitFor({ state: 'detached' });
    await page.locator('#hostSettingsStatus').getByText('Sharing updated.').waitFor();
    assert.equal(
      db
        .prepare(
          "SELECT capabilities FROM web_permissions WHERE identity_id=? AND subject_type='user' AND subject_id=?"
        )
        .get(draft.id, serviceId),
      undefined
    );
    await page.locator('#closeHostSettings').click();
    // A shared human sees only their granted account, not owner settings or write controls.
    const readerPassword = 'Synthetic_Browser_Reader_Password_1234';
    const readerId = Number(
      db
        .prepare("INSERT INTO web_users(username,password,kind,role,must_change) VALUES(?,?,'human','operator',0)")
        .run('fixture-browser-reader', require('../src/auth/identity').hashPassword(readerPassword)).lastInsertRowid
    );
    db.prepare(
      "INSERT INTO web_permissions(identity_id,subject_type,subject_id,capabilities) VALUES(?,'user',?,3)"
    ).run(draft.id, readerId);
    const ownDraft = require('../server').adminAPI(
      'POST',
      '/api/hosts',
      { name: 'fixture-reader-draft', address: 'draft.example.com' },
      asUser(readerId)
    ).id;
    const grantPage = await context.newPage();
    await grantPage.goto(base + '/admin#users');
    await grantPage.locator('#userList').getByRole('button', { name: 'fixture-browser-reader', exact: true }).click();
    const authorizeServer = async () => {
      await grantPage.getByRole('button', { name: 'Grant Add server', exact: true }).click();
      await grantPage.locator('#dialogBody').getByLabel('IPv4 address', { exact: true }).fill('192.0.2.44');
      await grantPage.locator('#dialogBody').getByLabel('SSH username', { exact: true }).fill('fixtureoperator');
      await grantPage
        .locator('#dialogBody')
        .getByLabel('Ed25519 fingerprint (SHA256)', { exact: true })
        .fill(
          'SHA256:' +
            require('node:crypto')
              .createHash('sha256')
              .update('synthetic-host')
              .digest('base64url')
              .replaceAll('-', '+')
              .replaceAll('_', '/')
        );
      await grantPage.locator('#dialogOK').click();
      await grantPage.getByRole('button', { name: 'Revoke Add server' }).waitFor();
    };
    await authorizeServer();
    await grantPage.screenshot({ path: 'browser-screenshots/enroll-admin.png' });
    await grantPage.getByRole('button', { name: 'Revoke Add server' }).click();
    await grantPage.locator('#dialogOK').click();
    await authorizeServer();
    await grantPage.close();
    const readerContext = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    try {
      const readerPage = await readerContext.newPage(),
        readerErrors = [];
      readerPage.on('pageerror', e => readerErrors.push(e.message));
      await readerPage.goto(base + '/');
      await readerPage.locator('#username').fill('fixture-browser-reader');
      await readerPage.locator('#loginPassword').fill(readerPassword);
      await readerPage.locator('#loginForm button[type=submit]').click();
      await readerPage.locator('#hostList .identity').waitFor();
      assert.equal(
        await readerPage.getByRole('button', { name: 'Host Settings for example-host', exact: true }).count(),
        0
      );
      await readerPage.getByRole('button', { name: 'Host Settings for fixture-reader-draft', exact: true }).click();
      await readerPage.locator('#hostShareRows').getByText('No SSH accounts yet.', { exact: true }).waitFor();
      const ownerButton = name => readerPage.getByRole('button', { name, exact: true });
      await ownerButton('Generate SSH key').click();
      await readerPage.locator('#dialogBody input').fill('fixtureowner');
      await readerPage.locator('#dialogOK').click();
      await ownerButton('Pin fingerprint').waitFor();
      assert.equal(await ownerButton('Activate account').count(), 0);
      await readerPage.screenshot({ path: 'browser-screenshots/owner-key.png' });
      await readerPage.setViewportSize({ width: 390, height: 844 });
      await readerPage.screenshot({ path: 'browser-screenshots/owner-key-narrow.png' });
      assert.ok(await readerPage.locator('#hostSettings').evaluate(el => el.scrollWidth <= el.clientWidth + 2));
      await readerPage.setViewportSize({ width: 1440, height: 900 });
      await ownerButton('Revoke key').click();
      await readerPage.locator('#dialogOK').click();
      await readerPage.locator('#dialogTitle').filter({ hasText: 'Remove retired public keys' }).waitFor();
      await readerPage.locator('#dialogOK').click();
      // Reopen Host Settings after the mutation and refresh have completed.
      await readerPage.locator('#hostSettingsStatus').getByText('SSH account updated.', { exact: true }).waitFor();
      await readerPage.locator('#closeHostSettings').click();
      await readerPage.getByRole('button', { name: 'Host Settings for fixture-reader-draft', exact: true }).click();
      await readerPage.getByText('Pending key cleanup', { exact: true }).waitFor();
      await readerPage.getByText('Local private key removed · Remote removal pending', { exact: true }).waitFor();
      await readerPage.screenshot({ path: 'browser-screenshots/owner-key-retirement.png' });
      await readerPage.setViewportSize({ width: 390, height: 844 });
      await readerPage.screenshot({ path: 'browser-screenshots/owner-key-retirement-narrow.png' });
      assert.ok(await readerPage.locator('#hostSettings').evaluate(el => el.scrollWidth <= el.clientWidth + 2));
      await readerPage.setViewportSize({ width: 1440, height: 900 });
      await ownerButton('Confirm remote removal').click();
      await readerPage.locator('#dialogOK').click();
      await readerPage.getByText('Pending key cleanup', { exact: true }).waitFor({ state: 'hidden' });
      await ownerButton('Manage key for fixtureowner').click();
      await ownerButton('Regenerate key').waitFor();
      assert.equal(db.prepare('SELECT enabled FROM identities WHERE host_id=?').get(ownDraft).enabled, 0);
      await readerPage.locator('#closeHostSettings').click();
      assert.ok(
        await readerPage
          .getByRole('button', { name: 'New SSH connection: fixture-reader-draft / fixtureowner', exact: true })
          .isDisabled()
      );
      await readerPage
        .getByRole('button', { name: 'New SSH connection: example-host / testoperator', exact: true })
        .click();
      await readerPage
        .locator('#tabs')
        .getByText(/Connected/)
        .waitFor();
      await readerPage.locator('#toggleFiles').click();
      await readerPage.locator('#files table').waitFor();
      await readerPage.locator('#fileReadOnly').waitFor();
      for (const id of ['upload', 'uploadMode', 'newFile', 'mkdir', 'fileRename', 'fileDelete'])
        assert.equal(await readerPage.locator('#' + id).isVisible(), true);
      for (const id of ['upload', 'uploadMode', 'newFile', 'mkdir', 'fileRename', 'fileDelete'])
        assert.equal(await readerPage.locator('#' + id).isDisabled(), true, id + ' must require write capability');
      await readerPage.screenshot({ path: 'browser-screenshots/workspace-shared-readonly.png' });
      const inboxAccount = Number(
        db
          .prepare("INSERT INTO identities(host_id,username,key_path,enabled) VALUES(?,'fixture-request','fixture',1)")
          .run(ownDraft).lastInsertRowid
      );
      db.prepare('UPDATE hosts SET enabled=1 WHERE id=?').run(ownDraft);
      db.prepare("INSERT INTO web_permissions VALUES(?,'user',?,8)").run(inboxAccount, serviceId);
      const requestId = require('node:crypto').randomUUID();
      db.prepare(
        "INSERT INTO access_requests(id,agent_id,identity_id,minutes,purpose,created,expires,status) VALUES(?,?,?,15,'diagnostics',?,?,'pending')"
      ).run(requestId, agentId, inboxAccount, Date.now(), Date.now() + 60000);
      const { adminAPI: approveFixture, request: requestFixture } = require('../server');
      approveFixture('POST', '/api/leases', { agent_id: agentId, identity_id: inboxAccount, minutes: 5 });
      const pendingCommand = requestFixture(agentId, inboxAccount, 'fixture-review-command');
      assert.equal(pendingCommand.status, 'pending_approval');
      await readerPage.locator('.account-menu summary').click();
      await readerPage.locator('#openRequests').press('Enter');
      await readerPage.locator('#requestsList').getByText('fixture-request@fixture-reader-draft').first().waitFor();
      await readerPage.locator('#requestsList').getByText('Waiting for host owner', { exact: true }).waitFor();
      assert.equal(
        await readerPage
          .locator('#requestsList details')
          .first()
          .evaluate(el => el.open),
        false
      );
      await readerPage.locator('#requestsList summary').first().press('Enter');
      await readerPage.getByRole('button', { name: 'Allow for 15 minutes', exact: true }).click();
      await readerPage
        .locator('#dialogInfo')
        .filter({ hasText: /same key, SSH account and lease until/ })
        .waitFor();
      await readerPage.locator('#dialogCancel').click();
      await readerPage.getByRole('button', { name: 'Allow until lease ends', exact: true }).waitFor();
      assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(pendingCommand.job_id).status, 'pending');
      await readerPage
        .locator('#ownerRequests')
        .getByText(/does not remember the command/)
        .waitFor();
      await readerPage.screenshot({ path: 'browser-screenshots/owner-requests.png' });
      await readerPage.setViewportSize({ width: 390, height: 844 });
      await readerPage.screenshot({ path: 'browser-screenshots/owner-requests-narrow.png' });
      assert.ok(await readerPage.locator('#ownerRequests').evaluate(el => el.scrollWidth <= el.clientWidth + 2));
      await readerPage.getByRole('button', { name: 'Deny', exact: true }).click();
      const leaseDuration = readerPage
        .locator('#dialogBody')
        .getByRole('spinbutton', { name: 'Lease duration (minutes)', exact: true });
      const grantAccess = readerPage
        .locator('#requestsList')
        .getByRole('button', { name: 'Grant access', exact: true });
      assert.equal(await readerPage.locator('#requestsList input[type=number]').count(), 0);
      await grantAccess.press('Enter');
      await leaseDuration.waitFor();
      assert.equal(await leaseDuration.inputValue(), '15');
      assert.equal(await leaseDuration.getAttribute('min'), '1');
      assert.equal(await leaseDuration.getAttribute('max'), '15');
      assert.ok(await leaseDuration.evaluate(el => document.activeElement === el));
      await leaseDuration.fill('5');
      await readerPage.locator('#dialogCancel').click();
      assert.equal(db.prepare('SELECT status FROM access_requests WHERE id=?').get(requestId).status, 'pending');
      await grantAccess.press('Enter');
      assert.equal(await leaseDuration.inputValue(), '15', 'cancelled edits do not persist');
      await leaseDuration.fill('16');
      await readerPage.locator('#dialogOK').click();
      assert.equal(await leaseDuration.isVisible(), true);
      assert.equal(db.prepare('SELECT status FROM access_requests WHERE id=?').get(requestId).status, 'pending');
      await leaseDuration.fill('0');
      await readerPage.locator('#dialogOK').click();
      assert.equal(await leaseDuration.isVisible(), true);
      await leaseDuration.fill('5');
      await readerPage.screenshot({ path: 'browser-screenshots/lease-confirm-narrow.png' });
      assert.ok(
        await readerPage.locator('#dialogTitle').evaluate(el => {
          const dialog = el.closest('dialog');
          return dialog.scrollWidth <= dialog.clientWidth + 2;
        })
      );
      await readerPage.setViewportSize({ width: 1280, height: 800 });
      await readerPage.screenshot({ path: 'browser-screenshots/lease-confirm.png' });
      await readerPage.setViewportSize({ width: 390, height: 844 });
      const leaseResponse = readerPage.waitForResponse(
        r => r.url().endsWith('/api/access-requests') && r.request().method() === 'POST'
      );
      await readerPage.locator('#dialogOK').click();
      const grantResponse = await leaseResponse;
      assert.equal(grantResponse.status(), 200, await grantResponse.text());
      assert.deepEqual(grantResponse.request().postDataJSON(), {
        request_id: requestId,
        decision: 'approved',
        minutes: 5
      });
      const granted = await grantResponse.json();
      assert.equal(granted.status, 'approved');
      assert.equal(granted.lease_active, true);
      await readerPage.getByText('No pending requests.', { exact: true }).waitFor();
      assert.equal(db.prepare('SELECT status FROM access_requests WHERE id=?').get(requestId).status, 'approved');
      assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(pendingCommand.job_id).status, 'denied');
      assert.equal(db.prepare('SELECT COUNT(*) n FROM leases WHERE identity_id=?').get(inboxAccount).n, 2);
      // A queued native close event from a cancelled dialog must not settle
      // the next confirmation, even when both interactions happen in one turn.
      const dialogRace = await readerPage.evaluate(async () => {
        const { UI } = await import('/assets/shared/dialog.mjs');
        const first = UI.confirm('Fixture first', 'Cancel this confirmation');
        document.getElementById('dialogCancel').click();
        const second = UI.confirm('Fixture second', 'Confirm this confirmation');
        document.getElementById('dialogOK').click();
        return Promise.all([first, second]);
      });
      assert.deepEqual(dialogRace, [false, true]);
      const once = requestFixture(agentId, inboxAccount, 'fixture-confirm-once');
      await readerPage.locator('#refreshRequests').click();
      await readerPage.getByRole('button', { name: 'Approve once', exact: true }).click();
      await readerPage.locator('#dialogCancel').click();
      assert.equal(db.prepare('SELECT status FROM jobs WHERE id=?').get(once.job_id).status, 'pending');
      await readerPage.getByRole('button', { name: 'Approve once', exact: true }).click();
      await readerPage.locator('#dialogOK').click();
      await readerPage.getByText('No pending requests.', { exact: true }).waitFor();
      assert.equal(db.prepare('SELECT approval_user FROM jobs WHERE id=?').get(once.job_id).approval_user, readerId);
      assert.equal(db.prepare('SELECT COUNT(*) n FROM command_grants WHERE identity_id=?').get(inboxAccount).n, 0);
      db.prepare('DELETE FROM jobs WHERE identity_id=?').run(inboxAccount);
      db.prepare('DELETE FROM leases WHERE identity_id=?').run(inboxAccount);
      await readerPage.keyboard.press('Escape');
      await readerPage.locator('#ownerRequests').waitFor({ state: 'hidden' });
      await readerPage.locator('.account-menu summary').click();
      await readerPage.locator('#openRequests').click();
      const restored = await readerPage.locator('#ownerRequests').evaluate(async dialog => {
        const closed = new Promise(resolve => dialog.addEventListener('close', resolve, { once: true }));
        dialog.close();
        const atMenu = document.activeElement === document.querySelector('.account-menu summary');
        document.getElementById('toggleExplorer').focus();
        await closed;
        return [atMenu, document.activeElement.id];
      });
      assert.deepEqual(restored, [true, 'toggleExplorer']);
      db.prepare('DELETE FROM access_requests WHERE id=?').run(requestId);
      db.prepare('DELETE FROM identities WHERE id=?').run(inboxAccount);
      db.prepare('UPDATE hosts SET enabled=0 WHERE id=?').run(ownDraft);
      await readerPage.getByRole('button', { name: 'Show connections', exact: true }).press('Enter');
      await readerPage.locator('#claimServer').waitFor();
      await readerPage.locator('#claimServer').press('Enter');
      await readerPage.locator('#dialogBody input').fill('fixture-enrolled');
      await readerPage.screenshot({ path: 'browser-screenshots/enroll-narrow.png' });
      await readerPage.locator('#dialogOK').click();
      await readerPage.getByText('Approved SSH account: fixtureoperator', { exact: true }).waitFor();
      await readerPage.screenshot({ path: 'browser-screenshots/enroll-draft-narrow.png' });
      await readerPage.setViewportSize({ width: 1440, height: 900 });
      await readerPage.screenshot({ path: 'browser-screenshots/enroll-draft.png' });
      assert.equal(await readerPage.locator('#claimServer').isVisible(), false);
      const enrolled = db
        .prepare(
          "SELECT h.enabled,o.owner_id FROM hosts h JOIN host_ownership o ON o.host_id=h.id WHERE h.name='fixture-enrolled'"
        )
        .get();
      assert.equal(enrolled.enabled, 0);
      assert.equal(enrolled.owner_id, readerId);
      await readerPage.locator('#closeHostSettings').click();
      assert.deepEqual(readerErrors, []);
    } finally {
      await readerContext.close();
    }
    await page.locator('#reload').click();
    await page.waitForFunction(async () => {
      const { state } = await import('/assets/workspace/state.mjs');
      return state.hosts.length === 1;
    });
    assert.equal(
      await page.getByRole('button', { name: 'Host Settings for fixture-reader-draft', exact: true }).count(),
      0
    );
    const transferPage = await context.newPage();
    await transferPage.goto(base + '/admin#hosts/' + ownDraft);
    await transferPage.locator('#hostOwnership').getByText('fixture-browser-reader', { exact: true }).waitFor();
    for (const name of ['Edit host', 'Archive host', 'Move to group', 'Add SSH account'])
      assert.equal(await transferPage.getByRole('button', { name, exact: true }).count(), 0);
    assert.equal(await transferPage.locator('#hostAccounts button').count(), 0);
    const transferButton = transferPage.locator('#hostOwnership').getByRole('button', { name: 'Transfer ownership' });
    const newOwner = transferPage.getByLabel('New host owner');
    assert.equal(await newOwner.isVisible(), false);
    await transferButton.click();
    await newOwner.waitFor();
    assert.equal(await transferPage.locator('#confirmTransfer').isDisabled(), true);
    await newOwner.selectOption({ label: 'admin' });
    await transferPage.keyboard.press('Escape');
    await transferPage.locator('#transferDialog').waitFor({ state: 'hidden' });
    await transferButton.click();
    await newOwner.waitFor();
    assert.equal(await newOwner.inputValue(), '');
    await newOwner.selectOption({ label: 'admin' });
    assert.equal(await newOwner.locator('option').filter({ hasText: 'fixture-service' }).count(), 0);
    await transferPage.screenshot({ path: 'browser-screenshots/transfer.png' });
    await transferPage.setViewportSize({ width: 390, height: 844 });
    await transferPage.screenshot({ path: 'browser-screenshots/transfer-narrow.png' });
    await transferPage.locator('#confirmTransfer').click();
    await transferPage.locator('#hostOwnership').getByText('admin', { exact: true }).waitFor();
    await transferPage.getByRole('button', { name: 'Add SSH account', exact: true }).waitFor();
    assert.equal(db.prepare('SELECT owner_id FROM host_ownership WHERE host_id=?').get(ownDraft).owner_id, 1);
    await transferPage.close();
    db.prepare('DELETE FROM managed_ssh WHERE identity_id IN (SELECT id FROM identities WHERE host_id=?)').run(
      ownDraft
    );
    db.prepare('DELETE FROM identities WHERE host_id=?').run(ownDraft);
    db.prepare('DELETE FROM host_ownership WHERE host_id=?').run(ownDraft);
    db.prepare('DELETE FROM hosts WHERE id=?').run(ownDraft);
    db.prepare("DELETE FROM web_permissions WHERE identity_id=? AND subject_type='user' AND subject_id=?").run(
      draft.id,
      readerId
    );
    await page.locator('#toggleFolders').click();
    assert.equal(await page.locator('#hostList .identity').isVisible(), false);
    await page.locator('#toggleFolders').click();
    await page.locator('#hostList .identity').waitFor();
    const before = await page.evaluate(async id => {
      try {
        const { GatewayAuth } = await import('/assets/shared/auth.mjs');
        await GatewayAuth.ready;
        await GatewayAuth.request('/api/sftp/list', { identity_id: id, path: '.' });
        return 'allowed';
      } catch (e) {
        return e.message;
      }
    }, draft.id);
    assert.match(before, /Connected terminal session required/);
    await page.locator('#toggleExplorer').click();
    assert.equal(await page.locator('.app>aside').isVisible(), false);
    await page.locator('#toggleExplorer').click();
    await page.locator('#hostList .identity').waitFor();
    await page.screenshot({ path: 'browser-screenshots/workspace-connections.png' });
    await page.locator('#hostList .identity').click();
    await page
      .locator('#tabs')
      .getByText(/Connected/)
      .waitFor();
    assert.equal(await page.locator('#tabs .tab').count(), 1);
    assert.equal(await page.locator('#toggleFiles').isEnabled(), true);
    const terminalSession = await page.evaluate(async () => {
      const { state } = await import('/assets/workspace/state.mjs');
      return state.tabs.get(state.current).sessionId;
    });
    assert.ok(terminalSession);
    await page.locator('#hostList .identity').click();
    await page.locator('#tabs .tab').nth(1).getByText('Connected', { exact: true }).waitFor();
    await page.locator('#tabs .tab').first().getByText('Connected', { exact: true }).waitFor();
    const duplicate = await page.evaluate(async () => {
      const { state } = await import('/assets/workspace/state.mjs');
      const [id, tab] = [...state.tabs.entries()][1];
      return { id, active: state.current, session: tab.sessionId };
    });
    assert.ok(duplicate.session, 'second SSH session must have a ready session ID');
    assert.equal(duplicate.active, duplicate.id);
    assert.notEqual(duplicate.session, terminalSession);
    const sessionRows = page.locator('#hostList .explorer-session');
    assert.equal(await sessionRows.count(), 2);
    assert.equal(await sessionRows.nth(1).getAttribute('aria-pressed'), 'true');
    await sessionRows.first().click();
    assert.equal(await page.locator('#tabs .tab').count(), 2);
    assert.equal(await sessionRows.first().getAttribute('aria-pressed'), 'true');
    assert.equal(
      await page.evaluate(async () => {
        const { state } = await import('/assets/workspace/state.mjs');
        return state.tabs.get(state.current).sessionId;
      }),
      terminalSession
    );
    await sessionRows.nth(1).click();
    assert.equal(
      await page.evaluate(async () => {
        const { state } = await import('/assets/workspace/state.mjs');
        return state.tabs.get(state.current).sessionId;
      }),
      duplicate.session
    );
    await page.locator('#sessionPicker').click();
    assert.equal(await page.locator('#sessionResults button[data-choice^="tab:"]').count(), 2);
    await page.locator('#sessionResults button[data-choice^="tab:"]').nth(1).click();
    assert.equal(await page.locator('#tabs .tab').count(), 2);
    await page.keyboard.type("printf 'duplicate-shell-ok\\n'");
    await page.keyboard.press('Enter');
    await page.waitForFunction(async () => {
      const { state } = await import('/assets/workspace/state.mjs');
      const b = state.tabs.get(state.current).terminal.buffer.active;
      return Array.from({ length: b.length }, (_, i) => b.getLine(i)?.translateToString(true) || '').some(
        l => l.trim() === 'duplicate-shell-ok'
      );
    });
    await page.screenshot({ path: 'browser-screenshots/duplicate-sessions.png' });
    await page.locator('#toggleFiles').click();
    await page.locator('#files table').waitFor();
    assert.equal(
      await page.evaluate(async () => {
        const { state } = await import('/assets/workspace/state.mjs');
        return state.fileSession;
      }),
      duplicate.session
    );
    await sessionRows.first().click();
    assert.equal(await page.locator('[data-pane=files]').isVisible(), false);
    assert.equal(
      await page.evaluate(async () => {
        const { state } = await import('/assets/workspace/state.mjs');
        return state.tabs.get(state.current).sessionId;
      }),
      terminalSession
    );
    await page.locator('#tabs .tab').last().locator('.close-tab').click();
    assert.equal(await page.locator('#tabs .tab').count(), 1);
    assert.equal(await sessionRows.count(), 1);
    assert.equal(await sessionRows.first().getAttribute('aria-pressed'), 'true');
    await page.locator('#hostMetrics').getByText('Linux', { exact: true }).waitFor({ timeout: 20000 });
    await page.waitForFunction(
      async () => {
        const { state } = await import('/assets/workspace/state.mjs');
        return Number.isFinite(state.tabs.get(state.current)?.telemetry?.cpu);
      },
      {},
      { timeout: 25000 }
    );
    assert.ok(
      await page.evaluate(async () => {
        const { state } = await import('/assets/workspace/state.mjs');
        return state.tabs.get(state.current).telemetry.memory.total > 0;
      })
    );
    const otherContext = await browser.newContext();
    try {
      const other = await otherContext.newPage();
      await other.goto(base + '/');
      await other.locator('#username').fill('admin');
      await other.locator('#loginPassword').fill('Browser_Test_New_Password_1234');
      await other.locator('#loginForm button[type=submit]').click();
      await other.locator('#terminalArea').waitFor();
      const cross = await other.evaluate(
        async ({ id, session }) => {
          try {
            const { GatewayAuth } = await import('/assets/shared/auth.mjs');
            await GatewayAuth.ready;
            await GatewayAuth.request('/api/sftp/list', { identity_id: id, session_id: session, path: '.' });
            return 'allowed';
          } catch (e) {
            return e.message;
          }
        },
        { id: draft.id, session: terminalSession }
      );
      assert.match(cross, /Connected terminal session required/, 'another login cannot borrow a terminal session');
    } finally {
      await otherContext.close();
    }
    const mismatched = await page.evaluate(async id => {
      try {
        const { GatewayAuth } = await import('/assets/shared/auth.mjs');
        await GatewayAuth.ready;
        await GatewayAuth.request('/api/sftp/list', { identity_id: id, session_id: 'invalid-session', path: '.' });
        return 'allowed';
      } catch (e) {
        return e.message;
      }
    }, draft.id);
    assert.match(mismatched, /Connected terminal session required/);
    await page.keyboard.type("printf 'browser-ssh-ok\\n'");
    await page.keyboard.press('Enter');
    await page.waitForFunction(async () => {
      const { state } = await import('/assets/workspace/state.mjs');
      const t = state.tabs.get(state.current)?.terminal;
      if (!t) return false;
      const b = t.buffer.active;
      return Array.from({ length: b.length }, (_, i) => b.getLine(i)?.translateToString(true) || '').some(
        l => l.trim() === 'browser-ssh-ok'
      );
    });
    await page.screenshot({ path: 'browser-screenshots/terminal.png' });
    await page.setViewportSize({ width: 390, height: 844 });
    assert.ok(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 2),
      'workspace overflow'
    );
    await page.screenshot({ path: 'browser-screenshots/workspace-narrow.png', fullPage: true });
    await page.setViewportSize({ width: 1440, height: 900 });
    const checkTerminalFit = async () => {
      await page.waitForFunction(() => {
        const root = document.querySelector('.terminal-instance.active .xterm');
        const screen = root?.querySelector('.xterm-screen'),
          viewport = root?.querySelector('.xterm-viewport');
        if (!screen || !viewport || !screen.clientWidth) return false;
        const dx = root.clientWidth - screen.offsetWidth,
          dy = root.clientHeight - screen.offsetHeight;
        return (
          dx >= 0 &&
          dx < 32 &&
          dy >= 0 &&
          dy < 24 &&
          getComputedStyle(root).overflow === 'hidden' &&
          getComputedStyle(viewport).scrollbarWidth === 'none' &&
          [...root.querySelectorAll('.scrollbar')].every(bar => !bar.getClientRects().length)
        );
      });
      return page.locator('.terminal-instance.active .xterm-screen').evaluate(el => el.clientWidth);
    };
    const fullTerminalWidth = await checkTerminalFit();
    await page.locator('#toggleFiles').click();
    assert.equal(await page.locator('[data-pane=terminal]').isVisible(), true);
    await page.locator('#splitHandle').focus();
    await page.keyboard.press('ArrowLeft');
    assert.equal(await page.locator('#splitHandle').getAttribute('aria-valuenow'), '45');
    assert.ok((await checkTerminalFit()) < fullTerminalWidth, 'terminal shrinks with Files');
    await page.locator('#files table').waitFor();
    // A file chooser initiated on an earlier pane must not upload into a reopened pane.
    const chooserPromise = page.waitForEvent('filechooser');
    await page.locator('#upload').click();
    const chooser = await chooserPromise;
    await page.locator('#toggleFiles').click();
    await page.locator('#toggleFiles').click();
    await page.locator('#files table').waitFor();
    await chooser.setFiles({
      name: 'stale-picker-fixture.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from('fixture')
    });
    await page.waitForFunction(() =>
      document.getElementById('toast').textContent.includes('Connection or directory changed')
    );
    assert.equal(
      await page.locator('#files').getByRole('button', { name: 'stale-picker-fixture.txt', exact: true }).count(),
      0
    );
    await page.locator('#mkdir').click();
    await page.getByRole('dialog').getByRole('textbox', { name: 'Name' }).fill('browser-fixture-dir');
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await page
      .locator('#files')
      .getByRole('button', { name: /browser-fixture-dir/ })
      .waitFor();
    await require('./file-permissions.cjs')(page);
    const chooseUpload = async (name, bytes) => {
      const picker = page.waitForEvent('filechooser');
      await page.locator('#upload').click();
      await (await picker).setFiles({ name, mimeType: 'application/octet-stream', buffer: Buffer.alloc(bytes) });
    };
    await page.route(
      '**/api/sftp/list',
      route => route.fulfill({ status: 403, json: { error: 'Directory unavailable' } }),
      { times: 1 }
    );
    await page.locator('#fileEditPath').click();
    await page.locator('#dialogBody input').fill('/unavailable');
    await page.locator('#dialogOK').click();
    await page
      .locator('#files')
      .getByText(/Directory unavailable/)
      .waitFor();
    for (const id of ['upload', 'mkdir']) assert.ok(await page.locator('#' + id).isDisabled());
    await page.locator('#sftpReload').click();
    await page.locator('#files table').waitFor();
    assert.equal(await page.locator('#upload').getAttribute('title'), 'Upload to .');
    assert.ok(await page.locator('#mkdir').isEnabled());
    await require('./file-transfer.cjs')(page, chooseUpload);
    let uploads = 0,
      releaseUpload;
    const holdUpload = new Promise(resolve => {
      releaseUpload = resolve;
    });
    await page.route('**/api/sftp/upload', async route => {
      uploads++;
      await holdUpload;
      await route.fulfill({ status: 409, json: { error: 'Destination exists' } });
    });
    await page.route('**/api/sftp/transfer-status', route =>
      route.fulfill({ json: { phase: 'writing', bytes: 512, total: 1024 } })
    );
    await page.locator('#upload').click();
    await page.locator('#uploadFile').evaluate(input => {
      const file = new File([], 'large.bin');
      Object.defineProperty(file, 'size', { value: 10 * 2 ** 30 + 1 });
      Object.defineProperty(input, 'files', { value: [file], configurable: true });
      input.dispatchEvent(new Event('change'));
      delete input.files;
    });
    const result = page.locator('#uploadResult');
    await result.waitFor();
    assert.match(await result.innerText(), /10 GiB.*large\.bin/);
    assert.equal(uploads, 0);
    await chooseUpload('sample.bin', 1024);
    await page.locator('#fileProgress').waitFor();
    await page.locator('#fileActivity').filter({ hasText: '50%' }).waitFor();
    assert.equal(await page.locator('#fileProgress').evaluate(bar => bar.position), 0.5);
    assert.equal(uploads, 1);
    releaseUpload();
    await result.filter({ hasText: 'Destination exists' }).waitFor();
    await page.unroute('**/api/sftp/upload');
    await page.unroute('**/api/sftp/transfer-status');
    let publish = false,
      finishPublish;
    const publishing = new Promise(resolve => {
      finishPublish = resolve;
    });
    await page.route(
      '**/api/sftp/upload',
      async route => {
        await publishing;
        await route.fulfill({ json: { ok: true, cleanup_pending: true } });
      },
      { times: 1 }
    );
    await page.route('**/api/sftp/transfer-status', route =>
      route.fulfill({
        json: publish
          ? { phase: 'publishing', bytes: 1024, total: 1024 }
          : { phase: 'writing', bytes: 512, total: 1024 }
      })
    );
    await chooseUpload('cleanup.bin', 1024);
    await page.locator('#fileActivity').filter({ hasText: '50%' }).waitFor();
    assert.ok(await page.locator('#fileCancel').isEnabled());
    publish = true;
    await page.locator('#fileActivity').filter({ hasText: 'Cancellation is no longer available' }).waitFor();
    assert.ok(await page.locator('#fileCancel').isDisabled());
    finishPublish();
    await page.locator('#files table').waitFor();
    await result.filter({ hasText: 'Staging file cleanup is pending' }).waitFor();
    assert.match(await result.innerText(), /Uploaded successfully.*cleanup.bin/);
    await page.unroute('**/api/sftp/transfer-status');
    await page.locator('#sftpReload').click();
    await page.locator('#files table').waitFor();
    assert.ok(await result.isHidden());
    let uncertainUploads = 0;
    await page.route(
      '**/api/sftp/upload',
      route => {
        uncertainUploads++;
        return route.fulfill({
          status: 504,
          json: { error: 'Upload outcome unknown. Refresh and inspect the destination before retrying.' }
        });
      },
      { times: 1 }
    );
    await chooseUpload('uncertain.bin', 1024);
    await result.filter({ hasText: 'Upload outcome unknown' }).waitFor();
    assert.match(await result.innerText(), /Refresh and inspect.*uncertain.bin/);
    assert.ok(await result.evaluate(el => el.classList.contains('state-warning')));
    assert.equal(uncertainUploads, 1);
    await page.locator('#sftpReload').click();
    await page.locator('#files table').waitFor();
    assert.equal(uncertainUploads, 1, 'refresh must not retry publication');
    await page.route('**/api/sftp/upload', route => route.abort('failed'), { times: 1 });
    await chooseUpload('lost-response.bin', 1024);
    await result.filter({ hasText: 'Upload outcome unknown' }).waitFor();
    const previewFileName = 'browser-preview-fixture.txt',
      previewContent = 'Example <em>plain text</em>\nSecond line';
    const previewChooserPromise = page.waitForEvent('filechooser');
    await page.locator('#upload').click();
    await (
      await previewChooserPromise
    ).setFiles({ name: previewFileName, mimeType: 'text/plain', buffer: Buffer.from(previewContent) });
    const previewRow = page.locator('#files').getByRole('button', { name: previewFileName, exact: true });
    await result.filter({ hasText: 'Uploaded ' + previewFileName }).waitFor();
    await previewRow.click();
    await page.locator('#filePreview').press('Enter');
    await page.locator('#textPreviewContent').waitFor();
    assert.equal(await page.locator('#textPreviewSource').inputValue(), previewContent);
    assert.equal(await page.locator('#textPreviewSource').getAttribute('readonly'), '');
    assert.equal(await page.locator('#textPreview em').count(), 0);
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.getElementById('textPreviewSource').value);
    await require('./file-editor.cjs')(page);
    // Hold the browser transport response so the real terminal stays open
    // while the UI dispatches cancellation for the exact pending transfer.
    let startedTransfer,
      finishTransfer,
      announceTransfer,
      cancelled = false;
    const transferStarted = new Promise(resolve => {
      announceTransfer = resolve;
    });
    await page.route('**/api/sftp/download', async route => {
      startedTransfer = JSON.parse(route.request().postDataJSON().metadata);
      await new Promise(resolve => {
        finishTransfer = resolve;
        announceTransfer();
      });
      await route.fulfill({ status: 409, json: { error: 'File transfer cancelled' } });
    });
    await page.route('**/api/sftp/transfer-status', async route => {
      const request = route.request().postDataJSON();
      assert.deepEqual(request, {
        transfer_id: startedTransfer.transfer_id,
        identity_id: draft.id,
        session_id: terminalSession
      });
      await route.fulfill({
        json: cancelled
          ? { phase: 'failed', error: 'File transfer cancelled' }
          : { phase: 'reading', bytes: 3, total: null }
      });
    });
    await page.route('**/api/sftp/cancel', async route => {
      const request = route.request().postDataJSON();
      assert.match(startedTransfer.transfer_id, /^[a-f0-9]{32}$/);
      assert.deepEqual(request, {
        transfer_id: startedTransfer.transfer_id,
        identity_id: draft.id,
        session_id: terminalSession
      });
      await route.fulfill({ json: { ok: true } });
      cancelled = true;
      finishTransfer();
    });
    assert.equal(await page.locator('#fileOpen').getAttribute('aria-label'), 'Download');
    await page.locator('#fileOpen').click();
    await transferStarted;
    await page.getByText('SFTP read: 3 B', { exact: true }).waitFor();
    assert.equal(await page.locator('#fileProgress').getAttribute('value'), null);
    await page.locator('#fileCancel').waitFor();
    await page.locator('#fileCancel').press('Enter');
    await page.waitForFunction(() => document.getElementById('toast').textContent === 'File transfer cancelled');
    assert.equal(await page.locator('#fileCancel').isVisible(), false);
    assert.equal(await page.locator('#tabs').getByText('Connected', { exact: true }).count(), 1);
    await page.unroute('**/api/sftp/download');
    await page.unroute('**/api/sftp/cancel');
    await page.unroute('**/api/sftp/transfer-status');

    await page.locator('#fileDelete').click();
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.waitForFunction(() => document.getElementById('toast').textContent.includes('Deleted 1 entry'));

    assert.equal(await page.getByRole('button', { name: 'Files', exact: true }).textContent(), '');
    assert.equal(await page.locator('#sftpHidden').getAttribute('aria-pressed'), 'false');
    await page.locator('#mkdir').click();
    await page.getByRole('dialog').getByRole('textbox', { name: 'Name' }).fill('.browser-hidden-fixture');
    // The old table can already be visible while mkdir and the resulting
    // refresh are still pending. Keyboard press does not wait for enabled.
    const [freshListing] = await Promise.all([
      page.waitForResponse(
        response => new URL(response.url()).pathname === '/api/sftp/list' && response.request().method() === 'POST'
      ),
      page.getByRole('button', { name: 'Save', exact: true }).click()
    ]);
    assert.ok(freshListing.ok(), 'listing after creating the hidden folder must succeed');
    assert.ok((await freshListing.json()).entries.some(entry => entry.name === '.browser-hidden-fixture'));
    await page.locator('#files table').waitFor();
    await page.waitForFunction(() => !document.getElementById('sftpHidden').disabled);
    const hiddenFixture = page.getByRole('button', { name: '.browser-hidden-fixture', exact: true });
    assert.equal(await hiddenFixture.count(), 0);
    await page.locator('#sftpHidden').press('Enter');
    await hiddenFixture.waitFor();
    await hiddenFixture.press('Enter');
    await page.waitForFunction(() => document.getElementById('remoteDir').value === '.browser-hidden-fixture');
    await page.locator('#files table').waitFor();
    await page.locator('#fileEditPath').click();
    await page.locator('#dialogBody input').fill('unsubmitted-fixture-path');
    await page.locator('#dialogCancel').click();
    await page.locator('#sftpReload').click();
    await page.locator('#files table').waitFor();
    assert.equal(await page.locator('#remoteDir').inputValue(), '.browser-hidden-fixture');
    await page.locator('#sftpHome').click();
    await hiddenFixture.waitFor();
    assert.equal(await page.locator('#remoteDir').inputValue(), '.');
    const syncDirectory = page.locator('#sftpSync');
    await syncDirectory.press('Enter');
    const hook = page.getByLabel('Bash directory hook');
    await hook.waitFor();
    assert.equal(await hook.isEditable(), false);
    assert.match(await hook.inputValue(), /PROMPT_COMMAND/);
    await page.locator('#dialogBody button').click();
    await page.waitForFunction(() =>
      /Copied|Select and copy manually/.test(document.querySelector('#dialogBody button').textContent)
    );
    await page.locator('#dialogOK').click();
    await page.evaluate(async () => {
      const { state } = await import('/assets/workspace/state.mjs');
      const terminal = state.tabs.get(state.current).terminal;
      await new Promise(done => terminal.write('\x1b]7;file:///\x07', done));
    });
    assert.equal(await page.locator('#remoteDir').inputValue(), '.');
    await syncDirectory.press('Enter');
    await page.waitForFunction(
      () => document.getElementById('remoteDir').value === '/' && document.querySelector('#files table')
    );
    await page.locator('#sftpHome').click();
    await hiddenFixture.waitFor();
    await page.getByRole('checkbox', { name: 'Select .browser-hidden-fixture', exact: true }).check();
    assert.equal(await page.locator('#fileDelete').isEnabled(), true);
    assert.equal(await syncDirectory.isDisabled(), true);
    await page.locator('#sftpHidden').click();
    assert.equal(await hiddenFixture.count(), 0);
    assert.equal(await page.locator('#fileDelete').isDisabled(), true);
    await page.locator('#sftpHidden').click();
    await page.getByRole('checkbox', { name: 'Select .browser-hidden-fixture', exact: true }).check();
    await page.locator('#fileDelete').click();
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.waitForFunction(() => document.getElementById('toast').textContent.includes('Deleted 1 entry'));
    await page.locator('#toggleFiles').click();
    await page.locator('#toggleFiles').click();
    await page.locator('#files table').waitFor();
    assert.equal(await page.locator('#sftpHidden').getAttribute('aria-pressed'), 'false');

    assert.equal(await page.locator('.file-toolbar').count(), 1);
    assert.equal(await page.locator('#fileSearch,#sftpGo').count(), 0);
    const sortName = page.getByRole('button', { name: 'Sort by name', exact: true });
    const sortSize = page.getByRole('button', { name: 'Sort by size', exact: true });
    const sortedHeader = page.locator('#files th[aria-sort]');
    await sortName.press('Enter');
    assert.equal(await sortName.evaluate(button => document.activeElement === button), true);
    assert.equal(await sortedHeader.count(), 1);
    assert.equal(await sortedHeader.getAttribute('aria-sort'), 'descending');
    await page.keyboard.press('Enter');
    assert.equal(await sortedHeader.getAttribute('aria-sort'), 'ascending');
    await page.keyboard.press('Tab');
    assert.equal(await sortSize.evaluate(button => document.activeElement === button), true);
    await page.keyboard.press('Enter');
    assert.equal(await sortSize.evaluate(button => document.activeElement === button), true);
    assert.equal(await sortedHeader.getAttribute('aria-sort'), 'descending');
    await page.locator('#files').getByRole('button', { name: 'browser-fixture-dir', exact: true }).waitFor();
    assert.ok(
      await page
        .locator('#files th')
        .evaluateAll(c => c[1].getBoundingClientRect().width > c[2].getBoundingClientRect().width),
      'file name must receive the widest column'
    );
    await page.screenshot({ path: 'browser-screenshots/files.png' });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: 'browser-screenshots/files-narrow.png', fullPage: true });
    assert.ok(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 2),
      'file pane overflow'
    );
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.locator('#tabs').getByText('Connected', { exact: true }).waitFor();
    assert.equal(
      await page.locator('#toggleFiles').getAttribute('aria-pressed'),
      'true',
      'responsive resize keeps the same Files pane open'
    );
    await page.locator('[data-pane=files]').waitFor();
    await page.locator('#mkdir').click();
    await page.getByRole('dialog').getByRole('textbox', { name: 'Name' }).fill('browser-fixture-dir-second');
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByRole('checkbox', { name: 'Select browser-fixture-dir-second', exact: true }).waitFor();
    await page.getByRole('checkbox', { name: 'Select browser-fixture-dir', exact: true }).check();
    await page.getByRole('checkbox', { name: 'Select browser-fixture-dir-second', exact: true }).check();
    assert.equal(await page.locator('#fileOpen').isDisabled(), true);
    await page.getByRole('button', { name: 'Delete (2)', exact: true }).click();
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.waitForFunction(() => document.getElementById('toast').textContent.includes('Deleted 2 entries'));
    await page
      .getByRole('checkbox', { name: 'Select browser-fixture-dir-second', exact: true })
      .waitFor({ state: 'detached' });
    await page.locator('#mkdir').click();
    await page.getByRole('dialog').getByRole('textbox', { name: 'Name' }).fill('browser-fixture-dir');
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByRole('checkbox', { name: 'Select browser-fixture-dir', exact: true }).waitFor();
    const row = page.locator('#files tr').filter({ hasText: 'browser-fixture-dir' });
    await row.getByRole('checkbox', { name: 'Select browser-fixture-dir', exact: true }).check();
    await page.locator('#fileDelete').click();
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.locator('#files table').waitFor();
    await page
      .locator('#files')
      .getByRole('button', { name: /browser-fixture-dir/ })
      .waitFor({ state: 'detached' });
    // Xterm can reflow logical lines when the file split changes width. Read
    // wrapped rows together rather than mistaking a visual wrap for lost history.
    const hasHistory = async () => {
      const { state } = await import('/assets/workspace/state.mjs'),
        buffer = state.tabs.get(state.current).terminal.buffer.normal;
      let logical = '';
      for (let i = 0; i < buffer.length; i++) {
        const line = buffer.getLine(i);
        logical += (line?.isWrapped ? '' : '\n') + (line?.translateToString(true) || '');
      }
      return logical.includes('browser-ssh-ok');
    };
    await page.waitForFunction(hasHistory);
    const tabBefore = await page.evaluate(async () => {
      const { state } = await import('/assets/workspace/state.mjs');
      return state.current;
    });
    await page.locator('.terminal-instance.active .xterm-helper-textarea').focus();
    await page.keyboard.type('exit');
    await page.keyboard.press('Enter');
    await page.locator('#reconnect').waitFor();
    assert.equal(await page.locator('[data-pane=files]').isVisible(), false);
    await page.locator('#reconnect').click();
    await page.locator('#tabs').getByText('Connected', { exact: true }).waitFor();
    const freshShell = await page.evaluate(async () => {
      const { state } = await import('/assets/workspace/state.mjs'),
        tab = state.tabs.get(state.current);
      return { tab: state.current, session: tab.sessionId };
    });
    assert.equal(freshShell.tab, tabBefore);
    assert.ok(freshShell.session);
    assert.notEqual(freshShell.session, terminalSession);
    await page.waitForFunction(hasHistory);
    assert.equal(await page.locator('[data-pane=files]').isVisible(), false);
    await page.locator('#tabs .close-tab').click();
    await page.locator('#emptyTerminal').waitFor();
    assert.equal(await page.locator('#toggleFiles').isDisabled(), true);
    assert.equal(await page.locator('#hostMetrics').isVisible(), false);
    assert.equal(await page.locator('[data-pane=files]').isVisible(), false);
    await page.waitForFunction(
      async ({ id, session }) => {
        try {
          const { GatewayAuth } = await import('/assets/shared/auth.mjs');
          await GatewayAuth.ready;
          await GatewayAuth.request('/api/sftp/list', { identity_id: id, session_id: session, path: '.' });
          return false;
        } catch (e) {
          return /Connected terminal session required/.test(e.message);
        }
      },
      { id: draft.id, session: terminalSession }
    );
    // A multi-account host expands without connecting, including disabled accounts.
    const fixtureHost = db.prepare('SELECT host_id FROM identities WHERE id=?').get(draft.id).host_id;
    const secondAccount = db
      .prepare('INSERT INTO identities(host_id,username,key_path) VALUES(?,?,?)')
      .run(fixtureHost, 'fixture-disabled', '/nonexistent/fixture-key').lastInsertRowid;
    try {
      // A recovery shortcut is present only when the owner has configured it.
      // Keep exercising both actions on the collapsed multi-account header.
      db.prepare('INSERT INTO host_recovery(host_id,notes,kvm,hypervisor,shared) VALUES(?,?,?,?,?)').run(
        fixtureHost,
        'Fixture recovery instructions',
        0,
        0,
        0
      );
      await page.locator('#reload').click();
      const hostGroup = page.locator('#hostList details.host-group');
      const disclosure = hostGroup.locator('summary');
      await disclosure.waitFor();
      assert.equal(await hostGroup.locator('.identity').count(), 2);
      assert.equal(
        await hostGroup
          .getByRole('button', { name: 'New SSH connection: example-host / fixture-disabled', exact: true })
          .isDisabled(),
        true
      );
      await disclosure.focus();
      await page.keyboard.press('Enter');
      assert.equal(await hostGroup.locator('.identity:visible').count(), 0);
      for (const width of [1440, 390]) {
        await page.setViewportSize({ width, height: 900 });
        for (const [action, dialog] of [
          ['Host Settings', '#hostSettings'],
          ['Console & recovery', '#hostRecovery']
        ]) {
          const button = hostGroup.getByRole('button', { name: action + ' for example-host', exact: true });
          await button.waitFor();
          await button.press('Enter');
          await page.locator(dialog).waitFor();
          await page.keyboard.press('Escape');
          await page.locator(dialog).waitFor({ state: 'hidden' });
          assert.equal(await hostGroup.evaluate(group => group.open), false);
        }
      }
      await page.setViewportSize({ width: 1440, height: 900 });
      assert.equal(await page.locator('#tabs .tab').count(), 0);
      await disclosure.focus();
      await page.keyboard.press('Enter');
      assert.equal(await hostGroup.locator('.identity:visible').count(), 2);
      assert.equal(await page.locator('#tabs .tab').count(), 0);
      await page.screenshot({ path: 'browser-screenshots/workspace-multi-account.png' });
      await page.locator('#filter').fill('fixture-disabled');
      assert.equal(await page.locator('#hostList .identity:visible').count(), 1);
      assert.equal(await page.locator('#hostList .identity:visible').isDisabled(), true);
      await page.locator('#filter').clear();
    } finally {
      db.prepare('DELETE FROM host_recovery WHERE host_id=?').run(fixtureHost);
      db.prepare('DELETE FROM identities WHERE id=?').run(secondAccount);
    }
    assert.deepEqual(errors, []);
    await page.goto(
      base + '/admin#hosts/' + db.prepare('SELECT host_id FROM identities WHERE id=?').get(draft.id).host_id
    );
    await page.getByRole('button', { name: 'Manage example-host / testoperator', exact: true }).click();
    await page.getByRole('button', { name: 'Revoke key', exact: true }).click();
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.getByRole('textbox', { name: 'SSH public key', exact: true }).waitFor();
    assert.match(
      await page.getByRole('textbox', { name: 'SSH public key', exact: true }).inputValue(),
      /^ssh-ed25519 /
    );
    await page.getByRole('button', { name: 'Done', exact: true }).click();
    assert.equal(db.prepare('SELECT enabled FROM identities WHERE id=?').get(draft.id).enabled, 0);
    assert.equal(fs.existsSync(rotated), false);
    await page.getByRole('button', { name: 'Manage example-host / testoperator', exact: true }).click();
    await page.getByRole('button', { name: 'Generate replacement', exact: true }).click();
    await page.locator('#sshSetup').waitFor();
    assert.equal(db.prepare('SELECT enabled FROM identities WHERE id=?').get(draft.id).enabled, 0);
    assert.equal(await page.locator('#activateSSH').isDisabled(), true);
    assert.deepEqual(errors, []);
    await page.locator('#setupClose').click();
    await page.getByRole('button', { name: 'Edit host', exact: true }).click();
    await page.getByRole('dialog').getByRole('textbox', { name: 'Name', exact: true }).fill('fixture-host-renamed');
    await page.getByRole('dialog').getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByRole('heading', { name: 'fixture-host-renamed', exact: true }).waitFor();
    const changedPort = Number(process.env.TEST_SSH_PORT) === 2223 ? 2224 : 2223;
    await page.getByRole('button', { name: 'Edit host', exact: true }).click();
    await page.getByRole('dialog').getByRole('spinbutton', { name: 'Port', exact: true }).fill(String(changedPort));
    await page.getByRole('dialog').getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Confirm', exact: true }).click();
    await page.waitForFunction(port => document.body.innerText.includes('127.0.0.1:' + port), changedPort);
    assert.equal(
      db.prepare('SELECT port FROM hosts WHERE id=(SELECT host_id FROM identities WHERE id=?)').get(draft.id).port,
      changedPort
    );
    await page.screenshot({ path: 'browser-screenshots/host-edit-result.png', fullPage: true });
    await page.locator('.account-menu summary').click();
    await page.locator('#signout').click();
    await page.waitForURL('**/login?next=%2Fadmin');
    await page.locator('#loginForm').waitFor({ state: 'visible' });
    assert.equal(await page.locator('#userForm').count(), 0);
    console.log(
      'Chromium login, managed SSH onboarding/rotation/revoke, real SSH shell, SFTP, responsive UI and logout PASS'
    );
  } finally {
    if (browser) await browser.close();
    await server.shutdown();
    await new Promise(r => server.close(r));
    db.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch(e => {
  console.error(e);
  process.exitCode = 1;
});
