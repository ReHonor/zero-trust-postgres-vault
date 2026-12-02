"use strict";
let csrf=document.body.dataset.csrf,role='',busy=false,pending=null;
// Fresh for every document, including duplicated tabs. No tokens/passwords or
// authentication bindings in URL, localStorage or sessionStorage.
const tabContext=crypto.randomUUID().replaceAll('-','');
const login=document.querySelector('#login'),terminal=document.querySelector('#terminal'),output=document.querySelector('#output'),input=document.querySelector('#sql'),command=document.querySelector('#command'),loginError=document.querySelector('#login-error');
function trimOutput(){while(output.textContent.length>150000&&output.children.length>1)output.firstElementChild.remove();}
function append(text,kind='result'){const line=document.createElement('pre');line.className='terminal-entry terminal-'+kind;line.textContent=text;output.append(line);trimOutput();input.scrollIntoView({block:'nearest'});}
function appendCommand(query){const line=document.createElement('div');line.className='terminal-entry command-history';const prompt=document.createElement('span');prompt.className='history-prompt';prompt.textContent=role+'@appdb>';const text=document.createElement('span');text.className='command-text';text.textContent=query;line.append(prompt,document.createTextNode(' '),text);output.append(line);trimOutput();}

function showLogin(){document.body.classList.remove('logs-view');document.documentElement.classList.remove('logs-view');document.title='Vault login';logGeneration++;logBusy=false;logOffset=0;document.querySelector('#log-filters').reset();document.querySelectorAll('#logs-panel button').forEach(button=>button.disabled=false);document.querySelector('#log-entries').replaceChildren();document.querySelector('#log-notices').textContent='';document.querySelector('#log-status').textContent='';document.querySelector('#log-page').textContent='';document.querySelector('#admin-nav').hidden=true;document.querySelector('#logs-panel').hidden=true;document.querySelector('#sql-panel').hidden=false;terminal.hidden=true;login.hidden=false;output.textContent='';role='';pending=null;document.querySelector('#password').value='';document.querySelector('#username').focus();}
function showTerminal(account,banner){role=account;document.title=account+' · Vault SQL terminal';document.querySelector('#admin-nav').hidden=role!=='admin';setView(false);login.hidden=true;terminal.hidden=false;document.querySelector('#prompt').textContent=role+'@appdb>';if(banner)append(banner,'notice');input.focus();}
async function post(path,data){const response=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf,'X-Terminal-Tab':tabContext},body:JSON.stringify(data),cache:'no-store'});const result=await response.json();if(result.csrf)csrf=result.csrf;if(!response.ok){const error=Error(result.error||'Operation failed');error.status=response.status;throw error;}return result;}
login.addEventListener('submit',async event=>{event.preventDefault();const button=login.querySelector('button');button.disabled=true;loginError.textContent='';let password=document.querySelector('#password').value;document.querySelector('#password').value='';try{await sessionReady;const result=await post('/api/login',{username:document.querySelector('#username').value,password});password='';showTerminal(result.role,result.output);}catch(error){loginError.textContent=error.message;}finally{password='';button.disabled=false;}});
command.addEventListener('submit',async event=>{event.preventDefault();if(busy)return;const query=input.value.trim();if(!query)return;if(query==='\\clear'){output.textContent='';input.value='';return;}busy=true;input.disabled=true;appendCommand(query);try{if(!pending||pending.query!==query)pending={query,request_id:crypto.randomUUID().replaceAll('-','')};const result=await post('/api/sql',pending);if(result.status!=='unconfirmed')pending=null;input.value='';input.style.height='auto';if(result.logout){showLogin();return;}append(result.output,result.status==='denied'||result.status==='sql_error'?'error':result.status==='unconfirmed'?'warning':'result');if(result.duration_ms!==undefined)append('('+result.duration_ms+' ms)','timing');}catch(error){append(error.message,'error');if(error.status===401){showLogin();loginError.textContent='Session expired or access revoked. Sign in again.';}else if(error.status&&error.status<500)pending=null;}finally{busy=false;input.disabled=false;input.focus();}});
input.addEventListener('input',()=>{input.style.height='auto';input.style.height=input.scrollHeight+'px';});
input.addEventListener('keydown',event=>{if(event.key==='Enter'&&!event.shiftKey){event.preventDefault();command.requestSubmit();}});
const sessionReady=fetch('/api/state',{cache:'no-store',headers:{'X-Terminal-Tab':tabContext}}).then(response=>response.json()).then(result=>{if(result.csrf)csrf=result.csrf;if(result.authenticated)showTerminal(result.role,'Session restored. Type \\help for commands.');else showLogin();}).catch(()=>{showLogin();loginError.textContent='The authentication service is unavailable.';});

// Presentation state only: never sent to the login API or persisted.
const preview=document.querySelector('#mfa-preview');
preview.addEventListener('change',()=>{document.querySelector('#mfa-options').hidden=!preview.checked;});

const filters=document.querySelector('#log-filters'),entries=document.querySelector('#log-entries'),logStatus=document.querySelector('#log-status');
let logOffset=0,logBusy=false,logGeneration=0;
function setView(logs){
  const allowed=logs&&role==='admin';
  document.body.classList.toggle('logs-view',allowed);document.documentElement.classList.toggle('logs-view',allowed);
  document.querySelector('#sql-panel').hidden=allowed;
  document.querySelector('#logs-panel').hidden=!allowed;
  document.querySelector('#terminal-tab').setAttribute('aria-pressed',String(!allowed));
  document.querySelector('#logs-tab').setAttribute('aria-pressed',String(allowed));
  if(allowed)loadLogs();
}
document.querySelector('#terminal-tab').addEventListener('click',()=>setView(false));
document.querySelector('#logs-tab').addEventListener('click',()=>setView(true));
function element(tag,text,className){const node=document.createElement(tag);node.textContent=text;if(className)node.className=className;return node;}
async function loadLogs(){
  if(role!=='admin'||logBusy)return;
  logBusy=true;const generation=++logGeneration;logStatus.textContent='Loading records…';
  const data=Object.fromEntries(new FormData(filters));data.offset=logOffset;
  document.querySelectorAll('#logs-panel button').forEach(button=>button.disabled=true);
  try{
    const result=await post('/api/admin/logs',data);
    if(role!=='admin'||generation!==logGeneration)return;
    entries.replaceChildren();
    for(const event of result.events){
      const card=element('article','','log-entry');card.setAttribute('role','listitem');
      const title=element('div','','log-title');
      title.append(element('span',event.severity,'tag '+event.severity.toLowerCase()),element('strong',event.event));
      card.append(title,element('p',event.time+' · '+event.account+' · '+event.source+(event.sqlstate?' · SQLSTATE '+event.sqlstate:''),'log-meta'),element('p',event.reason,'log-reason'));
      if(event.dbuser)card.append(element('p','Database identity: '+event.dbuser,'log-meta'));
      const detail=element('details','');detail.append(element('summary','View log details'),element('pre',event.detail));card.append(detail);entries.append(card);
    }
    if(!result.events.length)entries.append(element('p','No records match these filters.'));
    logStatus.textContent=result.total+' matching records · '+result.counts.Critical+' Critical · '+result.counts.Normal+' Normal · snapshot '+result.snapshot;
    document.querySelector('#log-notices').textContent=result.notices.join(' ');
    document.querySelector('#log-page').textContent=result.total?String(result.offset+1)+'–'+Math.min(result.offset+50,result.total)+' of '+result.total:'0 records';
    document.querySelectorAll('#logs-panel button').forEach(button=>button.disabled=false);
    document.querySelector('#log-prev').disabled=logOffset===0;document.querySelector('#log-next').disabled=!result.has_more;
  }catch(error){
    if(role!=='admin'||generation!==logGeneration)return;
    entries.replaceChildren();logStatus.textContent=error.message;
    document.querySelectorAll('#logs-panel button').forEach(button=>button.disabled=false);
    if(error.status===401){showLogin();loginError.textContent='Session expired or access revoked. Sign in again.';}
  }finally{if(generation===logGeneration)logBusy=false;}
}
filters.addEventListener('submit',event=>{event.preventDefault();logOffset=0;loadLogs();});
document.querySelector('#log-reset').addEventListener('click',()=>{filters.reset();logOffset=0;loadLogs();});
document.querySelector('#log-prev').addEventListener('click',()=>{logOffset=Math.max(0,logOffset-50);loadLogs();});
document.querySelector('#log-next').addEventListener('click',()=>{logOffset+=50;loadLogs();});
