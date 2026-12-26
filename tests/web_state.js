const fs = require('fs');
const vm = require('vm');
const assert = require('assert').strict;
const source = fs.readFileSync(require.resolve('../web/static/app.js'), 'utf8');
const elements = {};
function el(id) {
  return elements[id] ||= {
    value: '', innerHTML: '', textContent: '', style: {}, disabled: false,
    classList: { add() {}, remove() {}, contains() { return false; } },
    querySelector() { return null; }, focus() {},
  };
}
const app = {
  URLSearchParams, confirm: () => true,
  document: { getElementById: el, addEventListener() {}, querySelectorAll: () => [] },
  window: {}, setTimeout() {},
};
vm.createContext(app);
vm.runInContext(source.slice(0, source.indexOf('// ==================== Timers,')), app);
const state = vm.runInContext('state', app);
state.modules = [{imei:'111', alias:'A'}, {imei:'222', alias:'B'}];
state.selectedImei = '111';
const messages = [];
app.toast = (...args) => messages.push(args);

async function sms() {
  state.sims = [{imsi: 'sim1', current: {online:true, imei:'111'}}];
  let finish;
  const calls = [];
  app.api = async (url, opts) => {
    calls.push([url, JSON.parse(opts.body)]);
    return new Promise(resolve => { finish = resolve; });
  };
  state.currentSender = '10000';
  el('sms-send-sim').value = 'sim1';
  el('sms-text').value = 'demo';
  app.openNewConvModal();
  const ctrlEnter = {key:'Enter', ctrlKey:true, preventDefault() {}};
  app.onSmsKeydown(ctrlEnter);
  assert.equal(calls.length, 0);
  assert.equal(state.currentSender, '');
  el('sms-to').value = '10001';
  state.sims[0].current.online = false;
  app.onSmsKeydown(ctrlEnter);
  assert.equal(calls.length, 0);
  state.sims[0].current.online = true;
  const sending = app.sendSms();
  app.onSmsKeydown(ctrlEnter);
  assert.deepEqual(calls, [['/api/sms/send', {to:'10001', text:'demo', imsi:'sim1', module:'111'}]]);
  state.currentSender = '10002';
  el('sms-text').value = 'draft';
  finish({ok:true});
  await sending;
  assert.equal(state.currentSender, '10002');
  assert.equal(el('sms-text').value, 'draft');
  for (const result of [
    {ok:false, transportError:true, error:'timeout'},
    {ok:false, status:'unconfirmed', error:'待核实，勿重复发送'},
    {ok:false, status:'partial', error:'已确认 1/2，勿重复发送'},
  ]) {
    app.api = async () => result;
    await app.sendSms();
    assert.match(messages.at(-1)[0], /勿重复发送/);
    assert.doesNotMatch(messages.at(-1)[0], /发送失败/);
    assert.equal(el('sms-text').value, 'draft');
    assert.equal(el('btn-send-sms').disabled, false);
  }
  app.api = async () => {
    el('sms-text').value = 'next';
    state.currentSender = '10003';
    return {ok:true, warning:'短信已提交，本地记录保存异常，请勿重复发送。'};
  };
  await app.sendSms();
  assert.match(messages.at(-1)[0], /本地记录保存异常/);
  assert.equal(el('sms-text').value, 'next');
  state.currentSender = '10002';
  app.api = async () => ({ok:false, error:'unavailable'});
  await app.deleteCurrentConv();
  assert.equal(state.currentSender, '10002');
  await app.cancelUssd();
  assert.equal(el('ussd-out').textContent, 'unavailable');
  await app.runDataDiagnose();
  assert.equal(el('diag-checks').textContent, 'unavailable');
  assert.equal(el('diag-suggestions').innerHTML, '');
}

function scope() {
  const html = app.buildScopeDropdownHtml(['333']);
  assert.ok(html.includes('value="333" checked'));
  assert.ok(!html.includes('data-scope-all checked'));
  const all = { checked: false };
  const items = [{value:'111',checked:true},{value:'222',checked:true}];
  const dd = {
    dataset: {},
    querySelector: q => q.includes('scope-all') ? all : null,
    querySelectorAll: q => q.includes(':checked') ? items.filter(i => i.checked) : items,
  };
  for (const e of [all,...items]) e.closest = () => dd;
  assert.deepEqual([...app._syncScopeDropdown(dd)], ['111','222']);
  all.checked = true;
  app.onScopeSelectAll(all);
  assert.deepEqual([...app._syncScopeDropdown(dd)], []);
  items[0].checked = false;
  app.onScopeItemChange(items[0]);
  assert.equal(all.checked, false);
  assert.deepEqual([...app._syncScopeDropdown(dd)], ['222']);
  items[1].checked = false;
  assert.equal(app._syncScopeDropdown(dd), null);
}

async function retry() {
  let attempts = 0;
  app.api = async url => {
    if (url === '/api/notify/queue') return {
      ok:true, queue:['pending','sent','failed'].map((status,id) => ({status,id,channel:'test'})),
    };
    attempts++;
    return {ok:false, error:'target changed'};
  };
  await app.loadForwardQueue();
  const html = el('fwd-queue').innerHTML;
  assert.equal(html.match(/retryFwd/g).length, 1);
  assert.ok(html.includes('retryFwd(2, this)'));
  const button = {dataset:{channel:'test'}};
  app.confirm = () => false;
  await app.retryFwd(2, button);
  assert.equal(attempts, 0);
  app.confirm = () => true;
  await app.retryFwd(2, button);
  assert.equal(attempts, 1);
  assert.equal(messages.at(-1)[1], 'err');
}

async function apn() {
  let resolveA;
  const saves = [];
  app.api = async (url, opts) => {
    if (url === '/api/data?module=111') return new Promise(resolve => { resolveA = resolve; });
    if (url === '/api/data?module=222') return {ok:true, apn:''};
    saves.push(JSON.parse(opts.body));
    return {ok:false, saved:true, applied:false, error:'not applied'};
  };
  el('data-apn').value = 'old';
  const pending = app.loadModuleData();
  app.setSelectedModule('222');
  assert.equal(el('data-apn').value, '');
  await app.saveModuleApn();
  assert.equal(saves.length, 0);
  await app.loadModuleData();
  resolveA({ok:true, apn:'A-only'});
  await pending;
  assert.equal(el('data-apn').value, '');
  el('data-apn').value = 'B-only';
  await app.saveModuleApn();
  assert.deepEqual(saves, [{module:'222', apn:'B-only'}]);
  assert.equal(messages.at(-1)[1], 'err');
}

async function esim() {
  state.tab = 'devices';
  state.devSub = 'esim';
  const candidates = [{brand:'app1', aid:'ONE'}, {brand:'app2', aid:'TWO'}];
  const writes = [];
  let choose = null;
  app.prompt = () => choose;
  app.api = async (url, opts) => {
    if (url.includes('overview')) return {
      ok:true, has_esim:true, aid_candidates:candidates, profiles:[],
      aid:url.includes('&aid=TWO') ? 'TWO' : 'ONE', eid:'bound',
      pending_notifications:null, notification_list_ok:false,
    };
    writes.push(JSON.parse(opts.body));
    if (url.endsWith('switch')) return {ok:true, card_switched:true, reloaded:true, modem_iccid_verified:false};
    return {ok:true, status:'partial', remaining:1, remove_pending:1};
  };
  await app.loadEsim(true);
  await app.syncEsimNotifications();
  assert.equal(writes.length, 0);
  choose = '2';
  await app.loadEsim(true);
  assert.ok(el('esim-chip-info').innerHTML.includes('未知'));
  await app.syncEsimNotifications();
  assert.deepEqual(writes[0], {module:'222', eid:'bound', aid:'TWO'});
  assert.equal(messages.at(-1)[1], 'err');
  await app.switchEsim('123', 'enable');
  assert.equal(messages.at(-1)[1], 'err');
}

(async () => {
  await sms();
  scope();
  await retry();
  await apn();
  await esim();
  console.log('WEB_STATE_OK');
})().catch(err => { console.error(err); process.exitCode = 1; });
