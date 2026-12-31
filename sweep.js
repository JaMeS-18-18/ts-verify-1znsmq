// sweep.js — raw-CDP Turnstile render-parameter / hostname variant sweep (R64)
// usage: node sweep.js <outdir> <tag> <url> <spa|inject> <plan.json> [totalSec]
const { spawn, spawnSync } = require('child_process');
const fs = require('fs');
const pathmod = require('path');
const outdir = process.argv[2] || 'out';
const tag = process.argv[3] || 'v';
const url = process.argv[4] || 'https://app.amlcripto.com/login';
const mode = process.argv[5] || 'spa';
const planFile = process.argv[6];
const TOTAL = parseInt(process.argv[7] || '600', 10);
const plan = JSON.parse(fs.readFileSync(planFile, 'utf8'));
const WSImpl = globalThis.WebSocket || require('ws');
const SITEKEY = process.env.SITEKEY || '0x4AAAAAAEGVj8YTIpT6xZKj';
const LOGIN_URL = process.env.LOGIN_URL || 'https://api.amlcripto.com/api/auth/login';
const LOGIN_EMAIL = process.env.LOGIN_EMAIL || 'foaynuec@guerrillamailblock.com';
const LOGIN_PASSWORD = process.env.LOGIN_PASSWORD || 'Kj7mQv2xLp9w!';
const LOGIN_ORIGIN = process.env.LOGIN_ORIGIN || 'https://app.amlcripto.com';
const DO_LOGIN = process.env.LOGIN_ON_TOKEN !== '0';
const PORT = 9300 + (process.pid % 500);
const PROFILE = '/tmp/chrome_' + tag + '_' + process.pid;
const TMP = '/tmp/raw_' + process.pid + '.png';
const HOSTRULES = process.env.HOSTRULES || '';

function findChrome() {
  if (process.env.CHROME_BIN && fs.existsSync(process.env.CHROME_BIN)) return process.env.CHROME_BIN;
  for (const c of ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/opt/google/chrome/chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/lib/chromium/chromium']) {
    if (fs.existsSync(c)) return c;
  }
  return '/usr/bin/google-chrome';
}
const CHROME = findChrome();
const PY = `from PIL import Image;import sys;im=Image.open(sys.argv[1]).convert('RGB');px=list(im.getdata());d=sum(1 for r,g,b in px if r<110 and g<110 and b<110);g=sum(1 for r,g,b in px if g>120 and g>r+40 and g>b+40);rd=sum(1 for r,g,b in px if r>130 and g<80 and b<80);print(d,g,rd)`;
function classify(file) {
  const r = spawnSync('python3', ['-c', PY, file], {encoding:'utf8'});
  if (r.status !== 0) return {state:'ERR', d:0, g:0, rd:0, err:(r.stderr||'').slice(-160)};
  const [d,g,rd] = r.stdout.trim().split(/\s+/).map(Number);
  let state = 'other';
  if (d >= 40) state = 'checkbox'; else if (g >= 8) state = 'spinner'; else if (rd >= 8) state = 'error';
  return {state, d, g, rd};
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
const T0 = Date.now();
const el = () => ((Date.now()-T0)/1000).toFixed(1);
const logline = (s) => { console.log(el()+'s '+s); };

(async () => {
  fs.mkdirSync(outdir, {recursive:true});
  fs.rmSync(PROFILE, {recursive:true, force:true});
  logline('CHROME ' + CHROME + ' DISPLAY=' + (process.env.DISPLAY||'') + ' mode=' + mode + ' url=' + url + ' HOSTRULES=' + (HOSTRULES||'-'));
  const args = ['--no-sandbox','--disable-blink-features=AutomationControlled',
    `--remote-debugging-port=${PORT}`, `--user-data-dir=${PROFILE}`,
    '--window-size=1366,900','--window-position=0,0','--lang=pt-BR','--no-first-run','--no-default-browser-check',
    '--disable-features=Translate,OptimizationHints','--force-color-profile=srgb',
    '--enable-unsafe-webgpu','--enable-features=Vulkan','--use-vulkan=swiftshader','--enable-unsafe-swiftshader'];
  if (HOSTRULES) {
    const ip = HOSTRULES === '1' ? '104.18.9.208' : HOSTRULES;
    args.push('--host-resolver-rules=MAP brunhild.challenges.cloudflare.com ' + ip);
  }
  args.push('about:blank');
  const child = spawn(CHROME, args, {env: Object.assign({}, process.env), stdio: ['ignore','pipe','pipe']});
  child.stderr.on('data', d => {});
  let target = null;
  for (let i = 0; i < 60 && !target; i++) {
    await sleep(300);
    try {
      const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
      target = list.find(t => t.type === 'page');
    } catch(e) {}
  }
  if (!target) { console.error('NO TARGET'); child.kill(); process.exit(1); }
  const ws = new WSImpl(target.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  let id = 0; const pending = new Map();
  const netreq = new Map(); const netlog = []; const sessions = [];
  const send = (method, params={}, sessionId) => new Promise((res, rej) => {
    const i = ++id; pending.set(i, {res, rej});
    const msg = {id:i, method, params}; if (sessionId) msg.sessionId = sessionId;
    ws.send(JSON.stringify(msg));
  });
  const handleNet = (m) => {
    try {
      const sid = m.sessionId ? m.sessionId.slice(0,6) : 'main';
      if (m.method === 'Network.requestWillBeSent') {
        const u = m.params.request.url;
        if (/\/fo(\?|$|#)|\/i\/|brunhild|hagen|challenge-platform|\/rch\/|turnstile\/v0/.test(u)) {
          const key = (m.sessionId||'') + m.params.requestId;
          netreq.set(key, {url:u, t:Date.now()});
          netlog.push(el()+'s REQ ['+sid+'] '+m.params.request.method+' '+u.slice(0,240));
        }
      } else if (m.method === 'Network.responseReceived') {
        const key = (m.sessionId||'') + m.params.requestId;
        const r = netreq.get(key);
        if (r) {
          const h = m.params.response.headers || {};
          const chl = h['cf-chl-out'] || h['CF-CHL-OUT'] || '';
          const gen = h['cf-chl-gen'] || h['CF-CHL-GEN'] || '';
          netlog.push(el()+'s RESP ['+sid+'] '+m.params.response.status+' '+m.params.response.mimeType+' dur='+Math.max(0,Date.now()-r.t)+'ms chlout='+chl.length+' chlgen='+gen.length+' '+r.url.slice(0,180));
          r.status = m.params.response.status;
        }
      } else if (m.method === 'Network.loadingFailed') {
        const key = (m.sessionId||'') + m.params.requestId;
        const r = netreq.get(key);
        if (r) netlog.push(el()+'s FAIL ['+sid+'] '+m.params.errorText+' '+r.url.slice(0,160));
      }
    } catch(e) {}
  };
  ws.onmessage = ev => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { const {res, rej} = pending.get(m.id); pending.delete(m.id); if (m.error) rej(new Error(JSON.stringify(m.error))); else res(m.result); return; }
    if (m.method === 'Target.attachedToTarget') {
      try {
        const sid = m.params.sessionId; const ti = m.params.targetInfo || {};
        sessions.push({sid, type: ti.type, url: ti.url||''});
        send('Network.enable', {maxTotalBufferSize: 5000000, maxResourceBufferSize: 2000000}, sid).catch(()=>{});
        send('Target.setAutoAttach', {autoAttach:true, waitForDebuggerOnStart:false, flatten:true}, sid).catch(()=>{});
      } catch(e) {}
      return;
    }
    if (m.method && m.method.startsWith('Network.')) handleNet(m);
  };
  const ev = async (expression) => { try { const r = await send('Runtime.evaluate', {expression, returnByValue:true, awaitPromise:true}); return r.result ? r.result.value : undefined; } catch(e) { return undefined; } };

  await send('Emulation.setDeviceMetricsOverride', {width:1366, height:900, deviceScaleFactor:1, mobile:false});
  await send('Emulation.setTimezoneOverride', {timezoneId: 'America/Sao_Paulo'});
  await send('Emulation.setLocaleOverride', {locale: 'pt-BR'});
  try { await send('Page.enable'); } catch(e) {}
  try { await send('Page.setBypassCSP', {enabled:true}); } catch(e) {}
  try {
    await send('Page.addScriptToEvaluateOnNewDocument', {source: "(function(){try{window.__cfmsgs=[];window.addEventListener('message',function(e){try{var d=e.data;if(d&&(d.source==='cloudflare-challenge'||d.event)){window.__cfmsgs.push(d)}}catch(_){}})}catch(_){}})();"});
  } catch(e) {}
  try {
    await send('Network.enable', {maxTotalBufferSize: 8000000, maxResourceBufferSize: 4000000});
    await send('Target.setAutoAttach', {autoAttach:true, waitForDebuggerOnStart:false, flatten:true});
  } catch(e) { logline('NET_ERR ' + String(e).slice(0,120)); }

  await send('Page.navigate', {url});
  await sleep(1200);
  // wait page load
  for (let i = 0; i < 80; i++) {
    const rs = await ev('document.readyState');
    if (rs === 'complete') break;
    await sleep(500);
  }
  logline('NAV ' + await ev('location.href + " | webdriver=" + navigator.webdriver + " | plat=" + navigator.platform'));
  // wait for turnstile api ready (spa: page loads it; inject: add script tag if absent)
  let ready = false, injected = false;
  for (let i = 0; i < 120 && !ready; i++) {
    ready = await ev('!!(window.turnstile && typeof window.turnstile.render === "function")');
    if (!ready && mode === 'inject' && !injected) {
      injected = true;
      await ev(`(function(){try{var s=document.createElement('script');s.src='https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';s.async=true;s.onload=function(){window.__tsInject='loaded'};s.onerror=function(){window.__tsInject='error'};(document.head||document.documentElement).appendChild(s);window.__tsInject='added';}catch(e){window.__tsInject='exc:'+e}})()`);
      logline('INJECT api.js ' + await ev('String(window.__tsInject)'));
    }
    if (!ready) await sleep(500);
  }
  logline('TS_READY ' + ready + ' (' + await ev('String(window.__tsInject||"native")') + ')');

  const getWidgetInfo = async (vname) => {
    const s = await ev(`(function(){try{var d=document.getElementById('tsv_${vname}');if(!d)return null;var rs=[d.getBoundingClientRect()];var f=d.querySelector('iframe');if(f){rs.push(f.getBoundingClientRect());}var best=null;for(var i=0;i<rs.length;i++){var r=rs[i];if(r&&r.width>=100&&(!best||r.width>best.w)){best={x:r.x,y:r.y,w:r.width,h:r.height};}}return best?JSON.stringify(best):null;}catch(e){return null}})()`);
    if (!s) return null;
    try { return JSON.parse(s); } catch(e) { return null; }
  };
  const getVRec = async (vname) => {
    const s = await ev(`JSON.stringify(window.__tsv && window.__tsv[${JSON.stringify(vname)}] || null)`);
    try { return s ? JSON.parse(s) : null; } catch(e) { return null; }
  };
  const captureState = async (info) => {
    const scale = info.w / 300;
    const clip = {x: Math.max(0, Math.round(info.x + 4*scale)), y: Math.max(0, Math.round(info.y + 11*scale)),
                  width: Math.max(8, Math.round(36*scale)), height: Math.max(8, Math.round(38*scale)), scale: 1};
    if (clip.x + clip.width > 1366) clip.width = Math.max(4, 1366 - clip.x);
    if (clip.y + clip.height > 900) clip.height = Math.max(4, 900 - clip.y);
    const r = await send('Page.captureScreenshot', {format:'png', clip});
    fs.writeFileSync(TMP, Buffer.from(r.data, 'base64'));
    return classify(TMP);
  };
  const clickAt = async (info) => {
    const s = info.w / 300;
    const cx = Math.round(info.x + 20*s), cy = Math.round(info.y + 31*s);
    await send('Input.dispatchMouseEvent', {type:'mouseMoved', x:Math.min(1365,cx+47), y:Math.min(899,cy+2)});
    await sleep(80);
    await send('Input.dispatchMouseEvent', {type:'mouseMoved', x:cx, y:cy});
    await sleep(80);
    await send('Input.dispatchMouseEvent', {type:'mousePressed', x:cx, y:cy, button:'left', buttons:1, clickCount:1});
    await sleep(50);
    await send('Input.dispatchMouseEvent', {type:'mouseReleased', x:cx, y:cy, button:'left', buttons:0, clickCount:1});
    return {cx, cy};
  };
  const tryLogin = async (tok, vname) => {
    const body = JSON.stringify({email: LOGIN_EMAIL, password: LOGIN_PASSWORD, turnstileToken: tok, recaptchaToken: ''});
    const t = Date.now();
    try {
      const r = await fetch(LOGIN_URL, {method:'POST', headers:{
        'Content-Type':'application/json',
        'Accept':'application/json, text/plain, */*',
        'Accept-Language':'pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7',
        'Origin': LOGIN_ORIGIN,
        'Referer': LOGIN_ORIGIN + '/login',
        'User-Agent':'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36'}, body});
      const txt = await r.text();
      const rec = {variant: vname, status: r.status, dt: ((Date.now()-t)/1000).toFixed(2), body: txt.slice(0, 4000), at: new Date().toISOString()};
      fs.writeFileSync(pathmod.join(outdir, 'login_'+tag+'_'+vname+'.json'), JSON.stringify(rec, null, 1));
      logline('LOGIN ' + vname + ' status=' + r.status + ' body=' + txt.slice(0,240).replace(/\s+/g,' '));
      if (r.status === 200) {
        let j = null; try { j = JSON.parse(txt); } catch(e) {}
        if (j && j.token) {
          fs.writeFileSync(pathmod.join(outdir, 'jwt_'+tag+'.json'), JSON.stringify({variant: vname, user_id: j.user_id, email: j.email, token: j.token, at: new Date().toISOString()}, null, 1));
          fs.writeFileSync(pathmod.join(outdir, 'jwt.txt'), j.token);
          return true;
        }
      }
    } catch(e) { logline('LOGIN_ERR ' + String(e).slice(0,160)); }
    return false;
  };

  const results = [];
  let gotJwt = false; let gotToken = ''; let gotTokenVariant = '';
  for (let vi = 0; vi < plan.length; vi++) {
    if (gotJwt) break;
    if ((Date.now()-T0)/1000 > TOTAL - 5) { logline('TOTAL_BUDGET_EXCEEDED before ' + plan[vi].name); break; }
    const v = plan[vi];
    const vname = v.name;
    const opts = Object.assign({sitekey: SITEKEY, theme: 'light'}, v.opts || {});
    const nStart = netlog.length;
    const t0 = Date.now();
    const renderRes = await ev(`(function(){try{
      var old=document.getElementById('tsv_${vname}'); if(old) old.remove();
      var el=document.createElement('div'); el.id='tsv_${vname}';
      el.style.cssText='position:fixed;left:12px;top:12px;z-index:2147483647;background:#ffffff';
      document.body.appendChild(el);
      window.__tsv=window.__tsv||{};
      var o=${JSON.stringify(opts)};
      var rec={name:${JSON.stringify(vname)},token:'',errors:[],cbs:0,wid:null,render_exc:''};
      o.callback=function(t){rec.token=t;rec.cbs++;};
      o['error-callback']=function(c){rec.errors.push(String(c));};
      o['expired-callback']=function(){rec.errors.push('expired');};
      var wid=window.turnstile.render(el,o);
      rec.wid=wid;
      window.__tsv[${JSON.stringify(vname)}]=rec;
      return JSON.stringify({ok:true,wid:wid});
    }catch(e){ window.__tsv=window.__tsv||{}; window.__tsv[${JSON.stringify(vname)}]={name:${JSON.stringify(vname)},token:'',errors:['render_exc:'+String(e)],cbs:0,wid:null}; return JSON.stringify({ok:false,exc:String(e)}); }})()`);
    logline('VARIANT_START ' + vname + ' opts=' + JSON.stringify(v.opts||{}) + ' render=' + String(renderRes).slice(0,200));
    await sleep(800);
    if (v.exec) {
      const ex = await ev(`(function(){try{var w=window.__tsv[${JSON.stringify(vname)}]; if(w&&w.wid!=null){window.turnstile.execute(w.wid); return 'exec:'+w.wid;} return 'no-wid';}catch(e){return 'exec_exc:'+e}})()`);
      logline('EXECUTE ' + vname + ' ' + String(ex).slice(0,160));
    }
    const waitMs = (v.wait || 55) * 1000;
    let token = ''; let lastState = ''; let lastClick = 0; let attempts = 0; const states = [];
    while (Date.now() - t0 < waitMs && (Date.now()-T0)/1000 < TOTAL - 3) {
      const info = await getWidgetInfo(vname);
      if (info) {
        let sc = null;
        try { sc = await captureState(info); } catch(e) { sc = null; }
        if (sc && sc.state !== lastState) {
          states.push({el:((Date.now()-t0)/1000).toFixed(1), state:sc.state, d:sc.d, g:sc.g, rd:sc.rd});
          logline('STATE ' + vname + ' ' + sc.state + ' ' + JSON.stringify({d:sc.d,g:sc.g,rd:sc.rd}));
          lastState = sc.state;
        }
        if (sc && sc.state === 'checkbox' && attempts < 3 && Date.now() - lastClick > 2500) {
          attempts++;
          const pt = await clickAt(info);
          lastClick = Date.now();
          logline('CLICK ' + vname + ' #' + attempts + ' at ' + pt.cx + ',' + pt.cy);
        }
      }
      const rec = await getVRec(vname);
      if (rec && rec.token) { token = rec.token; break; }
      await sleep(450);
    }
    const rec = await getVRec(vname) || {};
    if (!token && rec.token) token = rec.token;
    const fo = netlog.slice(nStart).filter(l => /\/fo\/|brunhild|\/i\/|hagen/.test(l));
    const res = {name: vname, opts: v.opts || {}, exec: !!v.exec, token_len: token.length, token_prefix: token.slice(0,24), token: token || '',
                 errors: rec.errors || [], cbs: rec.cbs || 0, attempts, states, fo, elapsed: ((Date.now()-t0)/1000).toFixed(1)};
    results.push(res);
    logline('VARIANT_END ' + vname + ' tok_len=' + token.length + ' errors=' + JSON.stringify(rec.errors||[]) + ' attempts=' + attempts + ' fo=' + fo.length + ' elapsed=' + res.elapsed);
    // cleanup widget
    await ev(`(function(){try{var w=window.__tsv[${JSON.stringify(vname)}]; if(w&&w.wid!=null&&window.turnstile&&window.turnstile.remove){window.turnstile.remove(w.wid);} var d=document.getElementById('tsv_${vname}'); if(d) d.remove();}catch(e){}})()`);
    if (token && token.length > 100 && token !== 'XXXX.DUMMY.TOKEN.XXXX') {
      gotToken = token; gotTokenVariant = vname;
      fs.writeFileSync(pathmod.join(outdir, 'token_'+tag+'_'+vname+'.txt'), token);
      if (DO_LOGIN) {
        const ok = await tryLogin(token, vname);
        if (ok) { gotJwt = true; logline('GOT_JWT variant=' + vname); }
      }
    }
    await sleep(300);
  }
  const summary = {tag, url, mode, hostrules: HOSTRULES || '', ready, plan, elapsed: el(), gotToken: !!gotToken, gotTokenVariant, gotJwt,
                   variants: results, cfmsgs: JSON.parse(await ev('JSON.stringify((window.__cfmsgs||[]).slice(0,40))') || '[]'), netlog};
  fs.writeFileSync(pathmod.join(outdir, 'sweep_'+tag+'.json'), JSON.stringify(summary, null, 1));
  logline('SUMMARY ' + JSON.stringify({tag, ready, gotToken: !!gotToken, gotTokenVariant, gotJwt, variants: results.map(r=>({n:r.name, tok:r.token_len, err:r.errors, el:r.elapsed}))}));
  try { ws.close(); } catch(e) {}
  child.kill('SIGKILL');
  await sleep(300);
  process.exit(0);
})().catch(e => { console.error('FATAL', e); process.exit(1); });
