const $ = id => document.getElementById(id);
const rows = new Map();
let token = location.hash.slice(1);
let polling = false;
let ready = false;
let credentialSupport = false;
let certificateView = null;
let certificateSequence = 0;
let sshSupport = false;
let sshView = null;
let sshSequence = 0;
const names = {stopped:'未连接', starting:'准备连接', idle:'等待登录', password_pending:'验证证书',
  password_submitted:'正在登录', awaiting_sms:'等待短信验证码', sms_submitted:'正在验证',
  failed:'连接失败', expired:'验证已过期', cancelled:'已取消'};
const errors = {certificate_verification_failed:'网关证书验证未通过，请核实证书配置',
  authentication_rejected:'网关拒绝了本次认证', authentication_session_expired:'本次验证已过期，请停止后重新连接',
  native_authentication_failed:'认证未完成，请停止后重新连接', tunnel_start_rejected:'认证通过，但隧道未建立',
  first_connect_rejected:'网关拒绝了初始连接', link_selection_rejected:'网关线路选择失败',
  operation_failed:'上次启动或认证操作未完成', engine_unavailable:'VPN 引擎已退出或无法通信'};
const tlsReasons = {untrusted_chain:'网关证书链不受系统信任（可能使用了自签名或私有 CA 证书）。',
  expired:'网关证书已过期。', hostname_mismatch:'网关地址与证书名称不匹配。',
  certificate_invalid:'网关证书未通过系统校验。', dns_failed:'无法解析网关地址。',
  timeout:'连接网关超时。', connection_refused:'网关拒绝了 TCP 连接。',
  connection_failed:'网关 TLS 连接失败。', policy_failed:'证书校验失败，或证书与已配置的 SHA256 不一致。'};
function failureText(s) {
  if(!s)return '';
  if(s.error==='authentication_rejected') {
    const phase=s.attempt_id?(s.challenge_id?'短信验证码验证':'首次认证'):'认证';
    const code=Number.isInteger(s.last_response?.code)?`（返回码 0x${s.last_response.code.toString(16).padStart(8,'0')}）`:'';
    const sms=s.attempt_id&&!s.challenge_id?'尚未收到短信挑战。':'';
    return `网关拒绝了${phase}${code}。${sms}请核对账号信息及该网关的登录权限或终端策略。`;
  }
  const detail=s.certificate_diagnostic;
  if(s.error==='certificate_verification_failed' && detail && tlsReasons[detail.reason]) {
    if(['dns_failed','timeout','connection_refused','connection_failed'].includes(detail.reason)) {
      return `${tlsReasons[detail.reason]} 尚未提交账号密码，因此不会触发短信。请检查网关地址、端口和网络连通性；连接恢复后才能读取证书。`;
    }
    const code=Number.isInteger(detail.verify_code)?`（TLS 校验码 ${detail.verify_code}）`:'';
    return `${tlsReasons[detail.reason]}${code} 尚未提交账号密码，因此不会触发短信。可点击“查看证书”，核对后选择是否接受。`;
  }
  return errors[s.error]||s.control_error||'';
}

function node(tag, className, text) {
  const result = document.createElement(tag);
  if(className) result.className = className;
  if(text !== undefined) result.textContent = text;
  return result;
}
function button(text, action, cls='button') {
  const b = node('button', cls, text); b.type='button'; b.onclick=action; return b;
}
function field(text, type, name) {
  const label=node('label','field',text), input=node('input');
  Object.assign(input,{type,name,required:true,autocomplete:'off'});
  label.append(input); return {label,input};
}
function notice(text, error=false) {
  $('notice').textContent=text; $('notice').hidden=!text;
  $('notice').classList.toggle('is-error',error);
}
async function api(path, {method='GET',body,anonymous=false}={}) {
  const headers={};
  if(!anonymous) headers['X-VPN-Token']=token;
  if(body!==undefined) headers['Content-Type']='application/json';
  const response=await fetch(path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),
    credentials:'same-origin',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(20000)});
  const data=await response.json();
  if(!response.ok) throw new Error(data.error || '操作未完成');
  return data;
}
async function action(path,body={}) {
  try { await api(path,{method:'POST',body}); notice(''); await refresh(); }
  catch(e) { notice(e.message,true); }
}
function certificateError(text) {
  $('certificate-error').textContent=text;$('certificate-error').hidden=!text;
}
function certificateButtons() {
  const busy=certificateView?.saving===true;
  $('certificate-accept').disabled=busy||!certificateView?.review||!$('certificate-consent').checked;
  $('certificate-refresh').disabled=busy;
  $('certificate-clear').disabled=busy;
  $('certificate-cancel').disabled=busy;
  $('certificate-consent').disabled=busy;
}
async function showCertificate(id) {
  const row=rows.get(id);
  if(!row)return;
  const sequence=++certificateSequence;
  certificateView={id,review:null,saving:false};
  $('certificate-consent').checked=false;
  $('certificate-endpoint').textContent=`${row.profile.name} · ${row.profile.gateway}:${row.profile.port}`;
  $('certificate-sha256').textContent='正在读取…';
  $('certificate-previous').hidden=true;
  $('certificate-clear').hidden=!row.profile.approved_certificate_sha256;
  certificateError('');certificateButtons();
  if(!$('certificate-dialog').open)$('certificate-dialog').showModal();
  try {
    // The visible action only stops a terminal, failed instance, never a live login.
    if(row.profile.status.state==='failed') {
      await api(`/api/profiles/${id}/disconnect`,{method:'POST',body:{}});
      await refresh();
    }
    const review=await api(`/api/profiles/${id}/certificate-inspect`,{method:'POST',body:{}});
    if(sequence!==certificateSequence||!certificateView)return;
    certificateView.review=review;
    $('certificate-sha256').textContent=review.sha256;
    const previous=row.profile.approved_certificate_sha256;
    if(previous) {
      $('certificate-previous').textContent=previous===review.sha256?'与当前保存的指纹一致。':
        `注意：证书已变化。此前接受的指纹为 ${previous}。请核实变化原因后再决定是否替换。`;
      $('certificate-previous').hidden=false;
    }
  }catch(error){
    if(sequence!==certificateSequence||!certificateView)return;
    $('certificate-sha256').textContent='未能读取';certificateError(error.message);
  }
  if(sequence===certificateSequence)certificateButtons();
}
$('certificate-cancel').onclick=()=>$('certificate-dialog').close();
$('certificate-dialog').addEventListener('cancel',e=>{if(certificateView?.saving)e.preventDefault();});
$('certificate-dialog').addEventListener('close',()=>{certificateView=null;certificateSequence++;});
$('certificate-consent').onchange=certificateButtons;
$('certificate-refresh').onclick=()=>{if(certificateView)showCertificate(certificateView.id);};
$('certificate-form').onsubmit=async e=>{
  e.preventDefault();
  const view=certificateView;
  if(!view?.review||view.saving||!$('certificate-consent').checked)return;
  view.saving=true;certificateButtons();certificateError('');
  try {
    await api(`/api/profiles/${view.id}/certificate-accept`,{method:'POST',body:{
      review_id:view.review.review_id,sha256:view.review.sha256,accept_untrusted_certificate:true}});
    $('certificate-dialog').close();
    notice('已为此连接保存证书例外。请点击连接，然后完成短信验证。');await refresh();
  }catch(error){certificateError(error.message);}
  finally{view.saving=false;certificateButtons();}
};
$('certificate-clear').onclick=async()=>{
  const view=certificateView;
  if(!view||view.saving)return;
  view.saving=true;certificateButtons();certificateError('');
  try {
    await api(`/api/profiles/${view.id}/certificate-clear`,{method:'POST',body:{}});
    $('certificate-dialog').close();notice('已撤销此连接的证书例外，恢复系统 CA 校验。');await refresh();
  }catch(error){certificateError(error.message);}
  finally{view.saving=false;certificateButtons();}
};
function sshError(message) {
  $('ssh-error').textContent=message;$('ssh-error').hidden=!message;
}
async function previewSSH(initial=false) {
  const view=sshView;
  if(!view||view.busy)return;
  const sequence=++sshSequence;
  view.busy=true;view.review=null;
  $('ssh-save').disabled=true;$('ssh-refresh').disabled=true;$('ssh-username').disabled=true;
  $('ssh-preview').hidden=true;$('ssh-result').textContent='';sshError('');
  try {
    const body=initial?{}:{username:$('ssh-username').value.trim()};
    const result=await api(`/api/profiles/${view.id}/ssh-preview`,{method:'POST',body});
    if(sequence!==sshSequence||sshView!==view)return;
    view.review=result;$('ssh-username').value=result.username;
    $('ssh-preview').textContent=result.snippet;$('ssh-preview').hidden=false;
    $('ssh-result').textContent=result.mode==='unchanged'?`已有相同配置，可直接运行：${result.command}`:
      `${result.mode==='update'?'将更新工具管理的条目':'将添加此主机的配置'}。保存后运行：${result.command}`;
    $('ssh-save').disabled=result.mode==='unchanged';
  }catch(error){if(sshView===view)sshError(error.message);}
  finally{if(sshView===view){view.busy=false;$('ssh-refresh').disabled=false;$('ssh-username').disabled=false;}}
}
function showSSH(id) {
  const p=rows.get(id)?.profile;
  if(!p)return;
  sshView={id,busy:false,review:null};
  $('ssh-endpoint').textContent=`${p.name} · ${p.probe.host}:${p.probe.port} · SOCKS5 ${p.proxy_port}`;
  $('ssh-username').value='';$('ssh-dialog').showModal();previewSSH(true);
}
$('ssh-cancel').onclick=()=>{if(!sshView?.busy)$('ssh-dialog').close();};
$('ssh-dialog').addEventListener('cancel',e=>{if(sshView?.busy)e.preventDefault();});
$('ssh-dialog').addEventListener('close',()=>{sshView=null;sshSequence++;});
$('ssh-username').oninput=()=>{
  if(sshView)sshView.review=null;
  $('ssh-save').disabled=true;$('ssh-preview').hidden=true;$('ssh-result').textContent='用户名已修改，请重新预览。';
};
$('ssh-refresh').onclick=()=>{if($('ssh-username').reportValidity())previewSSH();};
$('ssh-form').onsubmit=async e=>{
  e.preventDefault();const view=sshView;
  if(!view?.review||view.busy)return;
  view.busy=true;$('ssh-save').disabled=true;$('ssh-refresh').disabled=true;$('ssh-username').disabled=true;sshError('');
  try {
    const result=await api(`/api/profiles/${view.id}/ssh-save`,{method:'POST',body:{
      username:view.review.username,revision:view.review.revision}});
    $('ssh-result').textContent=`${result.changed?'已保存':'已有相同配置'}，运行：${result.command}`+
      (result.backup?`。原配置备份：${result.backup}`:'');
  }catch(error){sshError(error.message);}
  finally{view.review=null;view.busy=false;$('ssh-refresh').disabled=false;$('ssh-username').disabled=false;}
};
function createRow(profile) {
  const row=node('article','vpn-row');
  const main=node('div','row-main'), mark=node('div','vpn-mark','VPN');
  const identity=node('div','identity'), title=node('div','vpn-name'), endpoint=node('div','endpoint');
  identity.append(title,endpoint);
  const status=node('span','vpn-status'), controls=node('div','row-actions');
  const stop=button('停止',()=>action(`/api/profiles/${profile.id}/disconnect`));
  const certificate=button('查看证书',()=>showCertificate(profile.id));
  const ssh=button('添加到 SSH 配置',()=>showSSH(profile.id));
  const forget=button('忘记账号密码',async()=>{
    const r=rows.get(profile.id);forget.disabled=true;
    try {
      await api(`/api/profiles/${profile.id}/credentials-forget`,{method:'POST',body:{}});
      r.username.value='';r.password.value='';r.usernameDirty=false;r.rememberDirty=false;
      notice('已清除这条连接保存的账号密码，当前 VPN 连接不受影响。');await refresh();
    }catch(error){notice(error.message,true);}
    finally{forget.disabled=false;}
  },'button button-quiet');
  const remove=button('删除',async()=>{
    if(!confirm(`删除连接“${title.textContent}”？`)) return;
    try {await api(`/api/profiles/${profile.id}`,{method:'DELETE',body:{}});await refresh();}
    catch(e){notice(e.message,true);}
  },'button button-quiet');
  controls.append(ssh,certificate,stop,forget,remove); main.append(mark,identity,status,controls);
  const auth=node('form','auth-panel'), inputs=node('div','auth-inputs');
  const username=field('VPN 账号','text','username'), password=field('密码','password','password');
  username.input.maxLength=383;password.input.maxLength=127;
  const connect=node('button','button button-primary','连接');connect.type='submit';
  inputs.append(username.label,password.label,connect);auth.append(inputs);
  const options=node('div','credential-options'), rememberLabel=node('label','check-field');
  const remember=node('input');remember.type='checkbox';remember.name='remember_credentials';remember.checked=true;
  rememberLabel.append(remember,document.createTextNode('保存账号密码到本机'));
  const savedHint=node('p','credential-hint');options.append(rememberLabel,savedHint);auth.append(options);
  username.input.oninput=()=>{const r=rows.get(profile.id);r.usernameDirty=true;renderCredentials(r);};
  remember.onchange=()=>{const r=rows.get(profile.id);r.rememberDirty=true;renderCredentials(r);};
  auth.onsubmit=async e=>{
    e.preventDefault();const r=rows.get(profile.id);
    if(r.submitting)return;
    r.submitting=true;connect.disabled=true;
    const body={username:username.input.value,password:password.input.value,
      remember_credentials:credentialSupport&&remember.checked};
    password.input.value='';
    try {
      if(r.profile.status.state!=='stopped')await api(`/api/profiles/${profile.id}/disconnect`,{method:'POST',body:{}});
      await api(`/api/profiles/${profile.id}/connect`,{method:'POST',body});
      r.usernameDirty=false;r.rememberDirty=false;notice('');await refresh();
    }catch(error){notice(error.message,true);}
    finally{body.password='';r.submitting=false;connect.disabled=r.profile.busy;}
  };
  const otp=node('form','auth-panel'), otpInputs=node('div','auth-inputs');
  const code=field('短信验证码','password','code');
  code.input.inputMode='numeric';code.input.pattern='[0-9]{4,10}';code.input.maxLength=10;
  const submit=node('button','button button-primary','提交验证码');submit.type='submit';
  otpInputs.append(code.label,submit);otp.append(otpInputs);
  const remaining=node('p','endpoint');otp.append(remaining);
  otp.onsubmit=async e=>{
    e.preventDefault();submit.disabled=true;
    const current=rows.get(profile.id).profile.status;
    const body={code:code.input.value,attempt_id:current.attempt_id,challenge_id:current.challenge_id};
    code.input.value='';await action(`/api/profiles/${profile.id}/sms`,body);body.code='';
  };
  const proxy=node('div','proxy-line'), trust=node('div','trust-line'), error=node('p','form-error row-error');
  row.append(main,proxy,trust,auth,otp,error);
  $('list').append(row);
  const value={row,title,endpoint,status,stop,remove,certificate,forget,ssh,auth,otp,submit,remaining,proxy,trust,error,profile,
    username:username.input,password:password.input,remember,options,savedHint,connect,
    usernameDirty:false,rememberDirty:false,submitting:false};
  rows.set(profile.id,value);return value;
}
function renderCredentials(r) {
  const p=r.profile;
  r.options.hidden=!credentialSupport;
  r.forget.hidden=!credentialSupport||!p.has_saved_credentials;
  if(credentialSupport) {
    if(!r.usernameDirty)r.username.value=p.saved_username||'';
    if(!r.rememberDirty)r.remember.checked=p.remember_credentials!==false;
  }
  const saved=credentialSupport&&p.has_saved_credentials&&r.username.value===p.saved_username;
  r.password.required=!saved;
  r.password.placeholder=saved?'已保存，留空使用；输入新密码可更新':'';
  r.savedHint.textContent=saved?(r.remember.checked?'已保存账号密码，下次可直接连接。短信验证码仍需每次输入。':
    '本次可使用已保存密码；点击连接时会清除本地记录。'):
    p.has_saved_credentials?'账号已修改，请输入对应密码。':'默认保存到本机；取消勾选可仅本次使用。短信验证码不保存。';
}
function render(data) {
  credentialSupport=data.capabilities?.saved_credentials===true;
  sshSupport=data.capabilities?.ssh_config===true;
  $('ssh-update').hidden=sshSupport;
  $('credential-update').hidden=credentialSupport;
  const ids=new Set(data.profiles.map(p=>p.id));
  for(const [id,r] of rows) if(!ids.has(id)){r.row.remove();rows.delete(id);}
  for(const p of data.profiles) {
    const r=rows.get(p.id)||createRow(p);r.profile=p;
    const s=p.status, stopped=s.state==='stopped', online=s.data_plane_ready===true;
    const retryable=['failed','expired','cancelled'].includes(s.state)||s.engine_alive===false;
    r.title.textContent=p.name;r.endpoint.textContent=`${p.gateway}:${p.port}`;
    r.status.textContent=online?'可访问内网':s.engine_alive===false?'连接已断开':s.authenticated?'隧道已建立，正在验证内网':names[s.state]||s.state;
    r.row.dataset.status=online?'connected':p.error||s.state==='failed'?'error':s.state==='awaiting_sms'?'otp':stopped?'disconnected':'starting';
    r.auth.hidden=!stopped&&!retryable;r.otp.hidden=s.state!=='awaiting_sms'||s.engine_alive===false;
    r.connect.textContent=stopped?'连接':'重新连接';r.connect.disabled=p.busy||r.submitting;
    renderCredentials(r);
    r.ssh.disabled=!sshSupport;
    r.ssh.title=sshSupport?'':'当前连接结束后重启管理器以启用';
    r.submit.disabled=p.busy;r.stop.hidden=stopped;r.stop.disabled=p.busy;r.remove.disabled=!stopped;
    r.certificate.disabled=p.busy||(!stopped&&s.state!=='failed');
    r.certificate.textContent=p.approved_certificate_sha256?'证书设置':'查看证书';
    r.trust.textContent=p.approved_certificate_sha256?'证书：已保存此连接的指纹例外':'';
    r.trust.hidden=!r.trust.textContent;
    r.remaining.textContent=`在当前登录会话内提交，有效期约 ${s.expires_in||0} 秒。`;
    r.proxy.textContent=`SOCKS5  127.0.0.1:${p.proxy_port}  ·  ${p.allowed_cidrs.join('、')}`;
    r.error.textContent=p.error||failureText(s)||(stopped&&p.last_failure?'上次失败：'+failureText(p.last_failure):'');
    r.error.hidden=!r.error.textContent;
  }
  $('empty').hidden=data.profiles.length!==0;
}
async function refresh() {
  if(polling||!ready)return;
  polling=true;
  try{render(await api('/api/state'));}
  catch(e){notice(e.message,true);}
  finally{polling=false;}
}
$('add').onclick=()=>{$('form-error').hidden=true;$('dialog').showModal();};
$('cancel').onclick=()=>$('dialog').close();
$('profile-form').onsubmit=async e=>{
  e.preventDefault();const f=new FormData(e.target);
  const body={name:f.get('name').trim(),gateway:f.get('gateway').trim(),port:Number(f.get('port')),
    proxy_port:Number(f.get('proxy_port')),allowed_cidrs:f.get('cidrs').split(/[,，\s]+/).filter(Boolean),
    probe:{host:f.get('probe_host').trim(),port:Number(f.get('probe_port'))},approved_certificate_sha256:f.get('pin').trim()};
  try{await api('/api/profiles',{method:'POST',body});$('dialog').close();e.target.reset();await refresh();}
  catch(error){$('form-error').textContent=error.message;$('form-error').hidden=false;}
};
$('doctor').onclick=async()=>{
  try{const d=await api('/api/environment');notice(d.ok?'环境检查通过，可创建独立连接。':`环境缺少：${Object.entries(d.checks).filter(([,v])=>!v).map(([k])=>k).join('、')}`,!d.ok);}
  catch(e){notice(e.message,true);}
};
$('shutdown').onclick=()=>action('/api/shutdown');
async function init(){
  try{
    if(token){history.replaceState(null,'','/');await api('/api/session',{method:'POST',body:{}});}
    else{token=(await api('/api/bootstrap',{anonymous:true})).token;}
    ready=true;await refresh();setInterval(refresh,2000);
  }catch(e){notice(e.message,true);$('add').disabled=true;}
}
init();
