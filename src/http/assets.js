'use strict';
const fs=require('node:fs'),path=require('node:path');
const ROOT=path.resolve(__dirname,'../..');
const LOGIN_UI=fs.readFileSync(path.join(ROOT,'login.html'),'utf8');
const ADMIN_UI=fs.readFileSync(path.join(ROOT,'ui.html'),'utf8');
const APP_UI=fs.readFileSync(path.join(ROOT,'app.html'),'utf8');
const publicAssets={
 '/web-login.js':path.join(ROOT,'web-login.js'),
 '/ui.css':path.join(ROOT,'ui.css'),
 '/favicon.svg':path.join(ROOT,'favicon.svg'),
 '/ui-common.js':path.join(ROOT,'ui-common.js'),
 '/vendor/xterm.js':require.resolve('@xterm/xterm/lib/xterm.js'),
 '/vendor/xterm.css':require.resolve('@xterm/xterm/css/xterm.css'),
 '/vendor/fit.js':require.resolve('@xterm/addon-fit/lib/addon-fit.js')
};

module.exports={LOGIN_UI,ADMIN_UI,APP_UI,publicAssets};
