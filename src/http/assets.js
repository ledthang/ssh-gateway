'use strict';
const fs=require('node:fs'),path=require('node:path');
const ROOT=path.resolve(__dirname,'../..');
const LOGIN_UI=fs.readFileSync(path.join(ROOT,'login.html'),'utf8');
const ADMIN_UI=fs.readFileSync(path.join(ROOT,'ui.html'),'utf8');
const APP_UI=fs.readFileSync(path.join(ROOT,'app.html'),'utf8');
const publicAssets={
 ...Object.fromEntries(["/assets/admin/accounts.mjs","/assets/admin/choices.mjs","/assets/admin/console.mjs","/assets/admin/discord.mjs","/assets/admin/editors.mjs","/assets/admin/main.mjs","/assets/admin/managed.mjs","/assets/admin/navigation.mjs","/assets/admin/resources.mjs","/assets/admin/reviewer.mjs","/assets/admin/state.mjs","/assets/admin/tables.mjs","/assets/shared/auth.mjs","/assets/shared/dialog.mjs","/assets/shared/dom.mjs","/assets/styles/admin-base.css","/assets/styles/admin-layout.css","/assets/styles/admin-navigation.css","/assets/styles/admin-resources.css","/assets/styles/contextual.css","/assets/styles/dialogs-login.css","/assets/styles/main.css","/assets/styles/telemetry.css","/assets/styles/tokens-base.css","/assets/styles/workspace-base.css","/assets/styles/workspace-layout.css","/assets/workspace/account.mjs","/assets/workspace/explorer.mjs","/assets/workspace/host-settings.mjs","/assets/workspace/file-model.mjs","/assets/workspace/file-requests.mjs","/assets/workspace/file-view.mjs","/assets/workspace/files.mjs","/assets/workspace/main.mjs","/assets/workspace/recovery.mjs","/assets/workspace/shell.mjs","/assets/workspace/serial.mjs","/assets/workspace/state.mjs","/assets/workspace/telemetry.mjs","/assets/workspace/terminal-diagnostics.mjs","/assets/workspace/terminal-paste.mjs","/assets/workspace/terminal.mjs"].map(url=>[url,path.join(ROOT,'public',url)])),
 '/licenses/project.txt':path.join(ROOT,'LICENSE'),
 '/licenses/xterm.txt':path.resolve(path.dirname(require.resolve('@xterm/xterm/lib/xterm.js')),'../LICENSE'),
 '/licenses/addon-fit.txt':path.resolve(path.dirname(require.resolve('@xterm/addon-fit/lib/addon-fit.js')),'../LICENSE'),
 '/favicon.svg':path.join(ROOT,'favicon.svg'),
 '/vendor/xterm.js':require.resolve('@xterm/xterm/lib/xterm.js'),
 '/vendor/xterm.css':require.resolve('@xterm/xterm/css/xterm.css'),
 '/vendor/qrcode.mjs':path.join(path.dirname(require.resolve('qrcode-generator')),'qrcode.mjs'),
 '/vendor/fit.js':require.resolve('@xterm/addon-fit/lib/addon-fit.js')
};

module.exports={LOGIN_UI,ADMIN_UI,APP_UI,publicAssets};
