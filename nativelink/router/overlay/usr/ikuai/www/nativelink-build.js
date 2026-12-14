/* NativeLink build UI. Secrets are only sent to the authenticated native RPC.
 * No local storage of credentials, arbitrary commands, or automatic upgrade. */
(function (root) {
  'use strict';
  const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
  const LABEL = /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/;
  const ARTIFACT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,179}$/;
  const STATES = ['queued', 'running', 'succeeded', 'failed', 'interrupted'];
  const TARGETS = {
    router: {title:'路由器固件编译', description:'由已配置的 Linux 构建机生成升级包和安装镜像。', action:'开始编译固件', artifacts:'产物：升级 BIN、安装 IMG.GZ、源码与校验清单'},
    android: {title:'Android 安装包', description:'使用 NativeLink 定制 APK 模板写入激活信息，再用构建机上的发布密钥重新签名。', action:'生成 Android APK', artifacts:'产物：已签名 APK、构建与签名校验记录'},
    ios: {title:'iPhone / iPad 安装包', description:'使用 NativeLink 定制 IPA 模板写入激活信息，重新签署主 App 与 VPN 扩展，并核对描述文件和权限。', action:'生成 iOS IPA', artifacts:'产物：已签名 IPA、构建与签名校验记录'}
  };

  function origin(value) {
    if (typeof value !== 'string' || value.length > 512 || /\s/.test(value)) throw new Error('请输入有效的 HTTPS 构建机地址。');
    let url;
    try { url = new URL(value); } catch (_) { throw new Error('请输入有效的 HTTPS 构建机地址。'); }
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/') throw new Error('构建机地址应为 HTTPS 域名或 IP 加端口，不包含路径、账号或查询参数。');
    return url.origin;
  }

  function ticketURL(ticket, configuredURL) {
    if (!ticket || typeof ticket.url !== 'string' || !Number.isSafeInteger(ticket.expires_at) || ticket.expires_at <= 0) throw new Error('下载凭据格式无效。');
    let url;
    try { url = new URL(ticket.url); } catch (_) { throw new Error('下载地址格式无效。'); }
    if (url.origin !== origin(configuredURL) || url.protocol !== 'https:' || url.username || url.password || url.hash || url.search || !/^\/downloads\/[A-Za-z0-9_-]{43}$/.test(url.pathname)) throw new Error('下载地址与已配置的构建机不一致。');
    return url.href;
  }

  function validateJob(job, kind = 'router') {
    if (!Object.prototype.hasOwnProperty.call(TARGETS, kind) || !job || !UUID.test(job.id) || !UUID.test(job.request_id) || job.kind !== kind || !LABEL.test(job.label) || !STATES.includes(job.state) || typeof job.stage !== 'string' || !Array.isArray(job.artifacts)) throw new Error('构建任务数据格式无效。');
    if (kind !== 'router' && (!['generic', 'router'].includes(job.activation) || (job.activation === 'router' && (!Number.isSafeInteger(job.activation_expires_at) || job.activation_expires_at <= 0)))) throw new Error('手机安装包激活信息格式无效。');
    for (const a of job.artifacts) {
      if (!a || !ARTIFACT.test(a.name) || !Number.isSafeInteger(a.size_bytes) || a.size_bytes < 0 || !/^[a-f0-9]{64}$/.test(a.sha256)) throw new Error('构建产物清单格式无效。');
    }
    return job;
  }

  function createRequest(label, cryptoAPI, kind = 'router', activation = 'generic', mode = '') {
    if (!Object.prototype.hasOwnProperty.call(TARGETS, kind)) throw new Error('请选择有效的生成目标。');
    if (kind !== 'router' && !((activation === 'generic' && mode === '') || (activation === 'router' && ['access','lend','both'].includes(mode)))) throw new Error('请选择有效的激活方式与首次连接用途。');
    if (!LABEL.test(label)) throw new Error('版本标记只能使用 1 至 48 位英文字母、数字、短横线和下划线，并以字母或数字开头。');
    if (!cryptoAPI || typeof cryptoAPI.getRandomValues !== 'function') throw new Error('当前浏览器不能生成任务标识，请使用更新的浏览器。');
    const bytes = new Uint8Array(16);
    cryptoAPI.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    const hex = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
    const request = { request_id: hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16) + '-' + hex.slice(16, 20) + '-' + hex.slice(20), kind, label };
    if (kind !== 'router') { request.activation = activation; if (activation === 'router') request.mode = mode; }
    return request;
  }

  function endpointIPv4(value) {
    if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$/.test(value) || value.split('.').some(part => Number(part) > 255)) throw new Error('请输入有效的 WireGuard IPv4 地址。');
    return value;
  }
  const helpers = { origin, ticketURL, validateJob, createRequest, endpointIPv4 };
  if (typeof module === 'object' && module.exports) module.exports = helpers;
  if (!root.document) return;

  const d = root.document;
  const $ = id => d.getElementById(id);
  const names = { queued: '排队中', running: '编译与验收中', succeeded: '完成（验收通过）', failed: '失败', interrupted: '已中断' };
  const stages = {
    queued: '等待构建机', starting: '准备构建', 'source-check': '校验固定源码', kit: '校验构建物料',
    environment: '检查构建环境', preflight: '检查构建环境', materials: '校验运行资源',
    'nativelink-host': '检查 NativeLink 集成', build: '编译并签名', image: '制作安装镜像', cloud: '制作安装镜像',
    host: '宿主回归检查', bios: 'BIOS 启动验收', uefi: 'UEFI 启动验收', 'upgrade-baseline': '准备升级基线',
    upgrade: '原生升级验收', probes: '准备网络测试', wg: 'WireGuard 实流验收', dns: 'DNS 矩阵验收',
    continuity: 'DNS 持续恢复验收', 'dns-continuity': 'DNS 持续恢复验收', roles: '网络用途切换验收',
    'nativelink-vm': 'NativeLink 整机联动验收', 'package-check': '检查交付条件',
    package: '打包与清单校验', packaging: '打包与清单校验', complete: '全部完成', done: '全部完成'
  };
  let target = 'router';
  let configured = null, jobs = [], selected = null, builderBusy = false, loaded = false;
  let pending = null, logOffset = 0, logText = '', logClipped = false;
  const MAX_LOG_CHARS = 256 * 1024;

  function node(tag, text, className) {
    const n = d.createElement(tag);
    if (text !== undefined) n.textContent = text;
    if (className) n.className = className;
    return n;
  }
  function message(text, error) {
    $('build-message').textContent = text;
    $('build-message').dataset.error = error ? 'true' : 'false';
  }
  function date(value) {
    const parsed = new Date(value);
    return Number.isFinite(parsed.getTime()) ? parsed.toLocaleString() : '无记录';
  }
  function bytes(n) {
    return n >= 1048576 ? (n / 1048576).toFixed(1) + ' MiB' : n >= 1024 ? (n / 1024).toFixed(1) + ' KiB' : n + ' B';
  }
  function newLabel() {
    return (target === 'router' ? 'V1_1-NativeLink-' : 'NativeLink-' + target + '-') + new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
  }
  function pendingKey() { return configured && configured.url ? 'NativeLink.build.pending:' + (target === 'router' ? '' : target + ':') + configured.url : ''; }
  function rememberPending(value) {
    pending = value;
    try {
      if (value) root.sessionStorage.setItem(pendingKey(), JSON.stringify(value));
      else root.sessionStorage.removeItem(pendingKey());
    } catch (_) { /* The in-memory request ID still makes retries idempotent. */ }
    updateControls();
  }
  function restorePending() {
    pending = null;
    try {
      const value = JSON.parse(root.sessionStorage.getItem(pendingKey()) || 'null');
      if (value && UUID.test(value.request_id) && value.kind === target && LABEL.test(value.label)) {
        if (target === 'router') pending = {request_id:value.request_id,kind:target,label:value.label};
        else if ((value.activation === 'generic' && !value.mode) || (value.activation === 'router' && ['access','lend','both'].includes(value.mode))) {
          pending = {request_id:value.request_id,kind:target,label:value.label,activation:value.activation};
          if (value.activation === 'router') pending.mode=value.mode;
        }
      }
    } catch (_) {}
    if (pending) { $('build-label').value = pending.label; if(target !== 'router') { $('build-activation').value=pending.activation; $('build-mode').value=pending.mode||'lend'; } }
    else if (!$('build-label').value) $('build-label').value = newLabel();
  }
  function updateControls() {
    for (const button of $('build-panel').querySelectorAll('button')) button.disabled = builderBusy;
    for (const input of $('builder-form').querySelectorAll('input,textarea')) input.disabled = builderBusy;
    $('build-start').disabled = builderBusy || !configured || !configured.configured;
    $('build-label').disabled = builderBusy;
    $('build-label').readOnly = !!pending;
    $('build-abandon').hidden = !pending;
    $('build-target').disabled = builderBusy;
    $('build-activation').disabled = builderBusy || !!pending;
    $('build-mode').disabled = builderBusy || !!pending;
    $('activation-router').disabled = !(configured && configured.binding_available);
    $('activation-mode-field').hidden = $('build-activation').value !== 'router';
    $('build-start').textContent = pending ? '重试提交同一任务' : TARGETS[target].action;
    $('activation-help').textContent = configured && configured.binding_available
      ? ($('build-activation').value === 'router' ? '自动写入本路由器的 HTTPS 地址和单次邀请。每个绑定包只能激活一台新手机，邀请从提交任务起 24 小时内有效；安装包请仅交给该手机使用。' : '不写入路由器地址或邀请；安装后在 App 中输入路由器生成的激活信息。')
      : '路由器手机服务尚未配置或未运行。目前可生成通用待激活安装包；完成公网地址与 HTTPS 配置后可绑定本路由器。';
    $('build-submit-note').textContent = pending
      ? '上次提交结果尚未确认。刷新任务会查找该请求；重试会沿用同一任务标识。“结束本次提交重试”只清除本页的重试记录，不会取消已被构建机接收的任务。'
      : target === 'router' ? '完成签名、打包和验收后，任务中会显示可下载的文件。升级固件仍在爱快“升级”页面操作。' : '构建机必须已有经过校验的 NativeLink 定制模板和有效签名材料。通过安装包与签名校验后才可下载；这不代表已完成手机真机连接验证。';
  }
  async function run(operation) {
    if (builderBusy) return;
    builderBusy = true;
    updateControls();
    try { await operation(); } catch (error) { message(error && error.message ? error.message : '操作未完成，请重试。', true); }
    finally { builderBusy = false; updateControls(); }
  }
  async function rpc(action, param, useTarget = true) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 45000);
    try {
      const response = await fetch('/Action/call', {
        method: 'POST', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ func_name: 'nativelink', action, param: useTarget ? {...param, target} : param }), signal: controller.signal
      });
      if (!response.ok) throw new Error('管理请求失败，请检查登录状态。');
      const result = await response.json();
      if (!result || result.Result !== 30000) throw new Error('路由器未确认操作完成。请检查登录权限、构建机连接、令牌和证书设置。');
      return result.Data;
    } catch (error) {
      if (error.name === 'AbortError') throw new Error('管理请求超时。请刷新任务核对结果，再使用同一请求重试。');
      throw error;
    } finally { clearTimeout(timer); }
  }
  function payload(value) {
    const encoded = new TextEncoder().encode(JSON.stringify(value));
    if (encoded.length > 49152) throw new Error('提交内容过大，请检查证书内容。');
    let binary = '';
    for (const value of encoded) binary += String.fromCharCode(value);
    return { payload_b64: root.btoa(binary) };
  }

  let setupBusy = false, setupState = null;
  function setupControls() {
    const locked = setupBusy || !setupState;
    $('setup-api-url').readOnly = !!(setupState && setupState.configured);
    $('setup-endpoint').readOnly = !!(setupState && setupState.configured);
    $('setup-api-url').disabled = setupBusy;
    $('setup-endpoint').disabled = setupBusy;
    $('setup-save').disabled = locked;
    $('setup-save').textContent = setupState && setupState.configured ? '启动接入服务' : '保存并启动手机接入';
    $('setup-refresh').disabled = setupBusy;
  }
  async function readSetup() {
    const value = await rpc('show', {TYPE:'setup'}, false);
    if (!value || typeof value.configured !== 'boolean') throw new Error('路由器接入设置格式无效。');
    if (value.configured && (typeof value.api_url !== 'string' || typeof value.wireguard_endpoint_ipv4 !== 'string')) throw new Error('路由器接入设置不完整。');
    setupState=value;
    $('setup-api-url').value=value.api_url||'';
    $('setup-endpoint').value=value.wireguard_endpoint_ipv4||'';
    $('setup-state').textContent=value.configured?'已配置 · 只读':'待配置';
    $('setup-message').textContent=value.configured?'已读取手机接入地址。可按原设置启动接入服务，然后生成绑定安装包；手机首次连接需确认系统 VPN 授权。':'先填写本路由器的公网接入地址，保存后再生成绑定手机安装包。';
    $('setup-message').dataset.error='false';
    setupControls();
  }
  async function runSetup(operation) {
    if(setupBusy)return;
    setupBusy=true;setupControls();
    try { await operation(); }
    catch(error) { $('setup-message').textContent=(error&&error.message)||'接入设置未完成，请刷新核对。';$('setup-message').dataset.error='true'; }
    finally {setupBusy=false;setupControls();}
  }
  $('setup-form').addEventListener('submit', event=>{
    event.preventDefault();
    runSetup(async()=>{
      if(!setupState)throw new Error('请先读取当前设置。已经配置的地址在此只读。');
      let api;
      try {api=origin(setupState.configured?setupState.api_url:$('setup-api-url').value.trim());}catch(_){throw new Error('请输入 HTTPS 路由器地址，只包含公网 IP/域名和端口。');}
      const endpoint=endpointIPv4(setupState.configured?setupState.wireguard_endpoint_ipv4:$('setup-endpoint').value.trim());
      $('setup-message').textContent=setupState.configured?'正在按已保存设置启动接入服务…':'正在生成路由器证书并启动手机接入服务…';
      try {await rpc('setup',payload({api_url:api,wireguard_endpoint_ipv4:endpoint}),false);}
      catch(error) {try{await readSetup();}catch(_){};throw new Error('未确认手机接入服务已启动。请读取当前设置核对；已保存的配置不会被覆盖。');}
      await readSetup();
      $('setup-message').textContent='手机接入设置已保存并启动。现在可生成绑定本路由器的手机安装包；请确保填写的地址和端口可从手机网络访问。';
      if(loaded&&target!=='router')await run(refreshAll);
    });
  });
  $('setup-refresh').addEventListener('click',()=>runSetup(readSetup));
  $('setup-api-url').addEventListener('change',()=>{
    if($('setup-endpoint').value)return;
    try {const host=new URL($('setup-api-url').value.trim()).hostname;endpointIPv4(host);$('setup-endpoint').value=host;}catch(_){}
  });

  async function readConfig() {
    const value = await rpc('show', { TYPE: 'builder' });
    if (!value || (value.kind && value.kind !== target) || typeof value.configured !== 'boolean' || typeof value.token_configured !== 'boolean' || typeof value.ca_configured !== 'boolean') throw new Error('构建机配置格式无效。');
    if (value.url) value.url = origin(value.url);
    if (value.configured && (!value.url || !value.token_configured)) throw new Error('构建机配置尚不完整。');
    const firstRead = configured === null;
    const changed = configured && configured.url !== value.url;
    configured = value;
    if (target !== 'router' && firstRead) $('build-activation').value = value.binding_available ? 'router' : 'generic';
    $('builder-url').value = value.url || '';
    $('builder-state').textContent = value.configured ? '已配置' : '待配置';
    $('builder-state').className = 'pill ' + (value.configured ? 'done' : 'wait');
    $('builder-token').placeholder = value.token_configured ? '已保存；地址不变时留空保留' : '输入构建机生成的 64 位令牌';
    $('builder-ca-help').textContent = value.ca_configured
      ? '已保存私有 CA。地址不变时留空保留；浏览器也需要信任该 CA 才能下载安装包。'
      : '使用受信任的公开证书时留空。使用私有 CA 时粘贴 PEM 证书；浏览器也需要信任该 CA 才能下载安装包。';
    $('builder-ca-clear-label').hidden = !value.ca_configured;
    $('build-recipe').textContent = value.recipe_id ? '固定配方：' + value.recipe_id : '固定的路由器固件配方';
    if (changed) {
      selected = null; jobs = []; logOffset = 0; logText = ''; logClipped = false;
      $('build-detail').hidden = true;
      $('build-label').value = '';
    }
    restorePending();
    updateControls();
  }
  async function readJobs() {
    if (!configured || !configured.configured) {
      jobs = [];
      renderJobs('先保存构建机连接，然后刷新任务。');
      return null;
    }
    const value = await rpc('show', { TYPE: 'build_jobs' });
    if (!value || !Array.isArray(value.jobs) || value.jobs.length > 100) throw new Error('构建任务列表格式无效。');
    jobs = value.jobs.map(job => validateJob(job, target));
    let recovered = null;
    if (pending) {
      recovered = jobs.find(job => job.request_id === pending.request_id && job.label === pending.label) || null;
      if (recovered) { rememberPending(null); $('build-label').value = newLabel(); }
    }
    renderJobs();
    return recovered;
  }
  function renderJobs(emptyText) {
    const table = $('build-jobs');
    table.replaceChildren();
    if (!jobs.length) {
      const row = node('tr'), cell = node('td', emptyText || '还没有构建任务。', 'empty');
      cell.colSpan = 5; row.append(cell); table.append(row); return;
    }
    for (const job of jobs) {
      const row = node('tr');
      if (selected && selected.id === job.id) row.className = 'selected';
      const label = node('td', job.label, 'job-label');
      const state = node('td');
      state.append(node('span', names[job.state], 'pill ' + (job.state === 'succeeded' ? 'done' : ['failed', 'interrupted'].includes(job.state) ? 'error' : 'wait')));
      const detail = node('td'), button = node('button', '查看');
      button.addEventListener('click', () => run(async () => {
        await selectJob(job.id, true);
        message('已读取任务状态与日志。');
      }));
      detail.append(button);
      row.append(label, state, node('td', stages[job.stage] || job.stage || '等待记录'), node('td', date(job.updated_at)), detail);
      table.append(row);
    }
    updateControls();
  }
  async function selectJob(id, resetLog) {
    if (!UUID.test(id)) throw new Error('任务标识无效。');
    const value = await rpc('show', { TYPE: 'build_status', job_id: id });
    const job = validateJob(value && value.job, target);
    if (job.id !== id) throw new Error('返回的任务标识不一致。');
    if (resetLog || !selected || selected.id !== id) { logOffset = 0; logText = ''; logClipped = false; }
    selected = job;
    const index = jobs.findIndex(row => row.id === job.id);
    if (index >= 0) jobs[index] = job;
    renderJobs();
    renderDetail();
    await readLog();
  }
  function renderDetail() {
    const job = selected;
    if (!job) return;
    $('build-detail').hidden = false;
    $('detail-title').textContent = job.label;
    $('detail-id').textContent = '任务：' + job.id + ' · 创建：' + date(job.created_at);
    const cleanup = {released:'未用邀请已回收', consumed:'邀请已使用，保留已激活手机', pending:'未用邀请待回收；刷新后重试，或等待正常到期', expired:'邀请已过期'};
    $('detail-summary').textContent = names[job.state] + ' · ' + (stages[job.stage] || job.stage || '等待记录') + (target === 'router' ? '' : ' · ' + (job.activation === 'router' ? '绑定单台手机邀请' : '通用待激活安装包')) + (job.activation_expires_at ? ' · 邀请有效至 ' + date(job.activation_expires_at * 1000) : '') + (cleanup[job.activation_cleanup] ? ' · ' + cleanup[job.activation_cleanup] : '');
    $('detail-error').hidden = !job.error;
    $('detail-error').textContent = typeof job.error === 'string' ? job.error : '';
    const artifacts = $('build-artifacts');
    artifacts.replaceChildren();
    if (job.state !== 'succeeded' || !job.artifacts.length) {
      artifacts.append(node('p', job.state === 'succeeded' ? '构建机未返回可下载文件。' : '任务通过对应校验后，这里会显示可下载的文件。', 'muted'));
      return;
    }
    for (const artifact of job.artifacts) {
      const row = node('article', undefined, 'artifact');
      row.append(node('div', artifact.name, 'artifact-name'));
      row.append(node('div', bytes(artifact.size_bytes), 'muted'));
      const actions = node('div', undefined, 'actions'), button = node('button', '获取下载链接');
      const link = node('a', '下载 ' + artifact.name, 'artifact-link');
      link.hidden = true; link.rel = 'noopener noreferrer'; link.referrerPolicy = 'no-referrer'; link.target = '_blank';
      const expires = node('span', '', 'muted');
      button.addEventListener('click', () => run(async () => {
        const ticket = await rpc('show', { TYPE: 'build_download', job_id: job.id, artifact: artifact.name });
        link.href = ticketURL(ticket, configured.url);
        link.hidden = false;
        expires.textContent = '单次下载，链接有效至 ' + date(ticket.expires_at * 1000);
        button.textContent = '重新获取链接';
        message('下载链接已生成，点击文件名开始下载。');
      }));
      actions.append(button, link, expires);
      row.append(actions, node('div', 'SHA-256', 'muted'), node('code', artifact.sha256));
      artifacts.append(row);
    }
    updateControls();
  }
  async function readLog() {
    if (!selected) return;
    const previousOffset = logOffset;
    const value = await rpc('show', { TYPE: 'build_log', job_id: selected.id, offset: String(logOffset) });
    if (!value || value.job_id !== selected.id || !Number.isSafeInteger(value.offset) || !Number.isSafeInteger(value.next_offset) || value.offset < logOffset || value.next_offset < value.offset || typeof value.text !== 'string' || value.text.length > 65536 || typeof value.eof !== 'boolean') throw new Error('构建日志格式无效。');
    if (value.truncated || value.offset > logOffset) logText += '\n[构建机日志已截断]\n';
    logText += value.text;
    logOffset = value.next_offset;
    if (logText.length > MAX_LOG_CHARS) { logText = logText.slice(-MAX_LOG_CHARS); logClipped = true; }
    $('build-log').textContent = (logClipped ? '[页面只保留最近 256 KiB 文字]\n' : '') + (logText || '构建机尚未输出日志。');
    $('build-log-note').textContent = (value.eof ? '已读取完整日志。' : logOffset === previousOffset ? '当前没有新增日志，请稍后刷新。' : '当前为分段日志，点击“读取后续日志”继续。') + ' 已读取至第 ' + logOffset + ' 字节。';
  }
  async function refreshAll() {
    message('正在读取构建机与任务状态…');
    await readConfig();
    const recovered = await readJobs();
    if (recovered) await selectJob(recovered.id, true);
    else if (selected) await selectJob(selected.id, false);
    message(configured.configured ? (recovered ? '已找到上次提交的任务，状态已更新。' : '已读取构建任务状态。') : '尚未配置构建机。先部署构建服务，再填写 HTTPS 地址和访问令牌。');
  }
  $('builder-form').addEventListener('submit', event => {
    event.preventDefault();
    run(async () => {
      const url = origin($('builder-url').value.trim());
      const token = $('builder-token').value.trim();
      const ca = $('builder-ca').value.trim();
      const clearCA = $('builder-ca-clear').checked;
      if (token && !/^[a-f0-9]{64}$/.test(token)) throw new Error('访问令牌应为构建机生成的 64 位小写十六进制字符。');
      if (!token && (!configured || !configured.token_configured || configured.url !== url)) throw new Error('首次配置或更换构建机地址时，请输入对应的访问令牌。');
      if (ca.length > 24576) throw new Error('CA 证书过大，最多支持 24 KiB。');
      if (ca && (!ca.startsWith('-----BEGIN CERTIFICATE-----') || !ca.includes('-----END CERTIFICATE-----'))) throw new Error('请粘贴 PEM 格式的 CA 证书。');
      if (ca && clearCA) throw new Error('粘贴新的 CA 证书时，请取消“改用系统信任的证书”。');
      const request = { url };
      if (token) request.token = token;
      if (clearCA || ca) request.ca_pem = clearCA ? '' : ca + '\n';
      message('正在保存构建机配置…');
      await rpc('build_config', payload(request));
      $('builder-token').value = ''; $('builder-ca').value = ''; $('builder-ca-clear').checked = false;
      await readConfig();
      try { await readJobs(); message('构建机配置已保存，任务列表已读取。'); }
      catch (_) { message('构建机配置已保存，但任务列表未读取成功。请检查构建机可达性、令牌和证书后刷新。', true); }
    });
  });
  $('build-start-form').addEventListener('submit', event => {
    event.preventDefault();
    run(async () => {
      if (!configured || !configured.configured) throw new Error('请先保存构建机连接。');
      if (!pending) {
        const activation = target === 'router' ? 'generic' : $('build-activation').value;
        if(target !== 'router' && activation === 'router' && !configured.binding_available) throw new Error('请先配置并启动手机接入服务，或选择通用待激活安装包。');
        rememberPending(createRequest($('build-label').value.trim(), root.crypto, target, activation, activation === 'router' ? $('build-mode').value : ''));
      }
      message('正在提交编译任务…');
      try { await rpc('build_start', payload(pending)); }
      catch (_) { throw new Error('暂未确认编译任务的提交结果。请先刷新任务；需要重试时会沿用同一任务标识。'); }
      let recovered;
      try { recovered = await readJobs(); }
      catch (_) { throw new Error('构建机已接收提交请求，但任务列表暂时不可读。请刷新任务核对结果。'); }
      if (recovered) { await selectJob(recovered.id, true); message('任务已提交，构建机将执行对应生成步骤和校验。'); }
      else message('提交请求已返回。请刷新任务核对任务状态；再次提交将使用同一请求标识。');
    });
  });
  $('build-target').addEventListener('change', () => {
    if (builderBusy || !Object.prototype.hasOwnProperty.call(TARGETS, $('build-target').value)) return;
    target=$('build-target').value; configured=null; jobs=[]; selected=null; pending=null; logOffset=0; logText=''; logClipped=false;
    $('builder-token').value=''; $('builder-ca').value=''; $('builder-ca-clear').checked=false;
    $('build-detail').hidden=true; $('build-label').value=newLabel();
    $('mobile-activation').hidden=target === 'router';
    $('build-heading').textContent=TARGETS[target].title;
    $('build-description').textContent=TARGETS[target].description;
    $('build-artifact-note').textContent=TARGETS[target].artifacts;
    renderJobs('正在读取此目标的任务…'); run(refreshAll);
  });
  $('build-activation').addEventListener('change', updateControls);
  $('build-refresh').addEventListener('click', () => run(refreshAll));
  $('build-abandon').addEventListener('click', () => {
    if (builderBusy || !pending) return;
    rememberPending(null);
    $('build-label').value = newLabel();
    message('已结束本页的提交重试。已被构建机接收的任务仍会继续执行；请在任务列表核对状态。');
  });
  $('build-detail-refresh').addEventListener('click', () => run(async () => {
    if (selected) { await selectJob(selected.id, false); message('已读取任务状态与后续日志。'); }
  }));
  $('build-log-next').addEventListener('click', () => run(readLog));
  $('build-log-reset').addEventListener('click', () => run(async () => {
    logOffset = 0; logText = ''; logClipped = false; await readLog();
  }));

  function tab(build, focus) {
    $('phone-panel').hidden = build;
    $('build-panel').hidden = !build;
    for (const [id, chosen] of [['tab-devices', !build], ['tab-build', build]]) {
      $(id).setAttribute('aria-selected', String(chosen)); $(id).tabIndex = chosen ? 0 : -1;
      if (focus && chosen) $(id).focus();
    }
    if (build && !loaded) { loaded = true; run(refreshAll); }
  }
  $('tab-devices').addEventListener('click', () => { root.history.replaceState(null, '', '#phones'); tab(false, false); });
  $('tab-build').addEventListener('click', () => { root.history.replaceState(null, '', '#firmware'); tab(true, false); });
  for (const id of ['tab-devices', 'tab-build']) {
    $(id).addEventListener('keydown', event => {
      if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) {
        event.preventDefault();
        const build = event.key === 'End' || (event.key !== 'Home' && id === 'tab-devices');
        root.history.replaceState(null, '', build ? '#firmware' : '#phones'); tab(build, true);
      }
    });
  }
  root.addEventListener('hashchange', () => tab(root.location.hash === '#firmware', false));
  $('build-label').value = newLabel();
  tab(root.location.hash === '#firmware', false);
  runSetup(readSetup);
})(typeof window === 'object' ? window : globalThis);
