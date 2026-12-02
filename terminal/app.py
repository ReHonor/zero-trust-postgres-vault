"""Vault userpass -> owned dynamic PostgreSQL session. SQL only; no shell."""
from collections import deque
from datetime import datetime,timezone
import hashlib,hmac,json,os,re,secrets,threading,time,uuid
from pathlib import Path
from urllib.parse import urlsplit
import requests,psycopg2
import ledger
from pglast import parse_sql,ast
from pglast.parser import ParseError
from flask import Flask,request,session,jsonify,render_template

ROLES={'analyst':'analyst_ro','app':'app_rw','admin':'dba_admin'}
VAULT_ADDR=os.getenv('TERMINAL_VAULT_ADDR','https://terminal-vault:8200').rstrip('/')
VAULT_CA=os.getenv('TERMINAL_VAULT_CA','/vault-ca/ca.crt')
PGHOST=os.getenv('PGHOST','postgres');PGDATABASE=os.getenv('PGDATABASE','appdb')
PGCA=os.getenv('PGSSLROOTCERT','/certs/ca.crt')
if urlsplit(VAULT_ADDR).scheme!='https':raise RuntimeError('Vault HTTPS is required')
key=os.environ.get('TERMINAL_SESSION_KEY','')
if len(key)<64:raise RuntimeError('Configure a random session signing key')
app=Flask(__name__)
app.secret_key=key
app.config.update(MAX_CONTENT_LENGTH=16384,SESSION_COOKIE_NAME='zt_terminal',SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE='Strict',SESSION_COOKIE_SECURE=False)
SESSIONS={};PENDING=deque(maxlen=64);GLOBAL=threading.RLock();SLOTS=threading.BoundedSemaphore(2)
ATTEMPTS={}

class Problem(Exception):
    def __init__(self,status,message):self.status=status;self.message=message

class Vault:
    def __init__(self,token=''):self.token=token
    def call(self,method,path,data=None):
        try:
            response=requests.request(method,VAULT_ADDR+'/v1/'+path,json=data,
                 headers={'X-Vault-Token':self.token} if self.token else {},verify=VAULT_CA,
                 timeout=(3,8),allow_redirects=False)
        except requests.RequestException:raise Problem(503,'Vault could not be reached securely. No database operation was run.') from None
        if response.status_code not in (200,204):
            if response.status_code in (400,403):raise Problem(401,'Authentication or authorization was refused by Vault.')
            raise Problem(503,'Vault could not complete the operation.')
        return response.json() if response.content else {}
    def revoke(self):self.call('POST','auth/token/revoke-self',{})

class Terminal:
    def __init__(self,role,vault,ttl):
        self.role,self.vault=role,vault;self.id=secrets.token_urlsafe(32)
        self.browser=None;self.tab=None
        self.deadline=time.time()+min(int(ttl),900);self.touched=time.time()
        self.lock=threading.RLock();self.conn=None;self.creds=None;self.db_deadline=0
        self.closed=False;self.receipts={};self.transport=None
    def redact(self,text):
        for value in [self.vault.token,(self.creds or {}).get('password')]:
            if value:text=text.replace(value,'[secret hidden]')
        return re.sub(r"(?i)(PASSWORD\s+)'(?:[^']|'')*'",r"\1'[secret hidden]'",text)
    def authorize(self):
        if self.closed or time.time()>=self.deadline or time.time()-self.touched>=300:
            raise Problem(401,'Session expired. Sign in again.')
        info=self.vault.call('GET','auth/token/lookup-self').get('data',{})
        if set(info.get('policies',[]))!={'terminal-'+self.role} or info.get('identity_policies'):
            raise Problem(401,'The Vault policy binding no longer matches this account.')
    def audit(self,kind,detail='',action='',sqlstate=''):
        if kind.startswith('SQL ') and re.search(r'(?i)\bPASSWORD\b',str(detail)):detail='[Password-related SQL text omitted]'
        ledger.record(self.role,kind,self.redact(str(detail)),(self.creds or {}).get('username'),action=action,sqlstate=sqlstate)
    def status(self):
        effective='not connected';transaction='disconnected'
        if self.conn and not self.conn.closed:
            code=self.conn.get_transaction_status()
            transaction={0:'idle',1:'active',2:'in transaction',3:'aborted: ROLLBACK required',4:'unknown'}.get(code,'unknown')
            if code in (0,2):
                with self.conn.cursor() as cursor:
                    cursor.execute('SELECT current_user,session_user,current_database()')
                    row=cursor.fetchone();effective=str(row[0])+' / session_user='+str(row[1])+' / database='+str(row[2])
            else:effective='not queried while transaction is '+transaction
        return {'output':'Vault account: '+self.role+' / policy terminal-'+self.role+' / username/password authentication'+
            '\nConfigured group: '+ROLES[self.role]+'\nSQL identity: '+effective+'\nTransaction: '+transaction+
            '\nVault login remaining: '+str(max(0,int(self.deadline-time.time())))+'s'+
            '\nDatabase lease remaining: '+str(max(0,int(self.db_deadline-time.time())))+'s'+
            '\nLast verified PostgreSQL TLS handshake: '+json.dumps(self.transport or {})+'\nVault transport: HTTPS, pinned private CA'}
    def disconnect(self):
        if self.conn:
            try:self.conn.close()
            except Exception:pass
        self.conn=None
    def close(self):
        self.closed=True;self.disconnect()
        try:self.audit('logout','Local connection closed; Vault token revocation requested')
        except Exception:app.logger.warning('Logout ledger write unavailable; continuing revocation')
        try:self.vault.revoke()
        except Problem:
            with GLOBAL:
                if len(PENDING)<64:PENDING.append((self.vault,self.deadline))
    def connect(self):
        self.disconnect()
        if not self.creds or time.time()>=self.db_deadline:
            response=self.vault.call('GET','database/creds/'+self.role)
            data=response.get('data',{});ttl=response.get('lease_duration',0)
            if not data.get('username') or not data.get('password') or not 0<int(ttl)<=300:
                raise Problem(503,'Vault returned an invalid database lease.')
            self.creds=data;self.db_deadline=min(self.deadline,time.time()+int(ttl))
        try:
            self.conn=psycopg2.connect(host=PGHOST,port=int(os.getenv('PGPORT','5432')),dbname=PGDATABASE,
                user=self.creds['username'],password=self.creds['password'],sslmode='verify-full',sslrootcert=PGCA,
                connect_timeout=5,application_name='vault-terminal:'+self.role+':'+self.id[:8])
            self.conn.autocommit=True
            with self.conn.cursor() as cursor:
                cursor.execute("SET statement_timeout='5s'; SET lock_timeout='2s'; SET idle_in_transaction_session_timeout='30s'")
                cursor.execute('SELECT current_user,ssl,version,cipher FROM pg_stat_ssl WHERE pid=pg_backend_pid()')
                row=cursor.fetchone()
                if not row or not row[1] or row[0]!=self.creds['username']:raise Problem(503,'Database identity or TLS verification failed.')
                self.transport={'version':row[2],'cipher':row[3],'sslmode':'verify-full'}
        except Exception as error:
            self.disconnect()
            if isinstance(error,Problem):raise
            raise Problem(503,'The database connection could not be established securely.') from None
        self.audit('connection','Temporary username issued/reused; verify-full PostgreSQL TLS confirmed')
        return 'Connected as '+self.creds['username']+' / '+PGDATABASE+' / '+self.transport['version']+' verify-full\nDatabase lease: '+str(max(0,int(self.db_deadline-time.time())))+'s. Type \\help for commands.'
    def run(self,query,request_id):
        self.authorize();self.touched=time.time()
        if not isinstance(query,str) or not query.strip() or len(query.encode())>8000:raise Problem(400,'Enter SQL or a terminal command (maximum 8000 bytes).')
        if not isinstance(request_id,str) or not re.fullmatch('[0-9a-f]{32}',request_id):raise Problem(400,'Invalid operation ID. Refresh the terminal.')
        signature=hashlib.sha256(query.encode()).hexdigest()
        if request_id in self.receipts:
            previous=self.receipts[request_id]
            if previous['signature']!=signature:raise Problem(409,'This operation ID was already used for different SQL.')
            if previous.get('uncertain'):raise Problem(409,'The previous outcome is unconfirmed. Inspect the database before repeating a write.')
            return previous['result']
        command=query.strip()
        if command=='\\logout':
            self.close();return {'output':'Signed out. Vault token revocation requested; database connection closed.','logout':True}
        if command=='\\status':return self.status()
        if command=='\\audit':return {'output':self.redact(ledger.evidence(self.role))}
        if command=='\\demo':return {'output':"Resettable schema: presentation (separate from original public tables).\nSELECT id, full_name, city FROM presentation.customers;\nSELECT id, product, amount_mad FROM presentation.orders;\nSELECT national_id FROM presentation.customers; -- restricted for analyst\nUPDATE presentation.orders SET amount_mad=449 WHERE id=1 RETURNING id,amount_mad; -- app/admin only\nOperator reset: python3 terminal/manage.py reset-data\nDo not reset while presentation transactions are open."}
        if command=='\\help':return {'output':'Commands: \\status (identity/TLS/lifetimes), \\audit (this account only), \\demo (resettable examples).\nSQL executes as your actual PostgreSQL role. Successful statements commit unless you use BEGIN / COMMIT / ROLLBACK.\n\\whoami  current identity\n\\tls     verified transport\n\\lease   remaining lifetimes\n\\connect open a connection; obtain a new own-role lease only after expiry\n\\clear   clear the screen\n\\logout  close connection and revoke your Vault token\nOne SQL statement per submission. Shift+Enter adds a line. No Ubuntu shell or COPY streaming. Transactions and temporary tables persist on this connection. Idle transactions time out after 30 seconds.'}
        if command=='\\tls':return {'output':json.dumps(self.transport or {},indent=2)}
        if command=='\\lease':return {'output':'Database lease: %ss; login: %ss; idle limit: 300s.' % (max(0,int(self.db_deadline-time.time())),max(0,int(self.deadline-time.time())))}
        if command=='\\connect':return {'output':self.connect()}
        if command=='\\whoami':query='SELECT current_user,session_user,current_database();'
        elif command.startswith('\\'):raise Problem(400,'Unknown terminal command. Type \\help. This is an SQL terminal, not an operating-system shell.')
        if time.time()>=self.db_deadline:
            self.disconnect();raise Problem(409,'Database lease expired. Type \\connect to request a new credential under your existing Vault login.')
        if not self.conn or self.conn.closed:raise Problem(409,'Connection closed. Type \\connect. An open transaction may have been rolled back.')
        try:statements=parse_sql(query)
        except (ParseError,ValueError,RecursionError):raise Problem(400,'Invalid SQL syntax.') from None
        if len(statements)!=1:raise Problem(400,'Submit one SQL statement at a time.')
        if isinstance(statements[0].stmt,ast.CopyStmt):raise Problem(400,'COPY streaming/file transfer is not supported by this terminal.')
        if len(self.receipts)>=100:raise Problem(429,'Session command limit reached. Sign out and sign in again.')
        if not SLOTS.acquire(blocking=False):raise Problem(429,'SQL workers are busy. Retry shortly.')
        self.receipts[request_id]={'signature':signature,'uncertain':True}
        started=time.monotonic();done=threading.Event();cancelled=threading.Event()
        def cancel():
            if not done.is_set():
                cancelled.set()
                try:self.conn.cancel()
                except Exception:pass
        timer=threading.Timer(6,cancel);timer.daemon=True;timer.start()
        result={};uncertain=False
        try:
            with self.conn.cursor() as cursor:
                cursor.execute(query)
                lines=[cursor.statusmessage or 'OK']
                if cursor.description:
                    columns=[str(c[0]) for c in cursor.description[:30]];rows=cursor.fetchmany(51)
                    lines+=[' | '.join(columns)]
                    budget=60000
                    for row in rows[:50]:
                        cells=['NULL' if cell is None else str(cell)[:1200] for cell in row[:30]]
                        line=' | '.join(cells);budget-=len(line)
                        if budget<0:lines.append('[Output truncated]');break
                        lines.append(line)
                    if len(rows)>50 or len(cursor.description)>30:lines.append('[Display limited to 50 rows / 30 columns]')
                done.set();timer.cancel();timer.join(timeout=1)
                if cancelled.is_set():raise TimeoutError()
                result={'output':self.redact('\n'.join(lines)),'status':'success'}
        except Exception as error:
            code=getattr(error,'pgcode',None)
            if code:
                primary=getattr(getattr(error,'diag',None),'message_primary',None) or 'PostgreSQL refused the statement.'
                result={'output':self.redact('ERROR '+code+': '+primary),'sqlstate':code,'status':'denied' if code=='42501' else 'sql_error'}
            else:
                uncertain=True
                result={'output':'Connection or cancellation outcome is unconfirmed. Inspect the database before repeating a write. Type \\connect if needed.','status':'unconfirmed'}
        finally:
            done.set();timer.cancel();SLOTS.release()
        result['duration_ms']=round((time.monotonic()-started)*1000)
        self.receipts[request_id].update(uncertain=uncertain,result=result)
        self.audit('SQL '+result.get('status','unknown'),query[:1000]+' | '+result.get('output','')[:600],action=type(statements[0].stmt).__name__,sqlstate=result.get('sqlstate',''))
        return result

@app.before_request
def guard():
    if request.path=='/healthz':return None
    if urlsplit('http://'+request.host).hostname not in ('localhost','127.0.0.1','::1'):
        raise Problem(403,'Use the localhost SSH tunnel.')
    if request.method=='POST':
        if request.headers.get('Origin') and request.headers['Origin']!=request.host_url.rstrip('/'):
            raise Problem(403,'Cross-origin submission refused.')
        supplied=request.headers.get('X-CSRF-Token','')
        if not supplied or not hmac.compare_digest(supplied.encode(),session.get('csrf','').encode()):raise Problem(403,'Refresh the login page.')

@app.after_request
def headers(response):
    response.headers.update({'Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'})
    return response

@app.errorhandler(Problem)
def problem(error):return jsonify(error=error.message),error.status

@app.errorhandler(Exception)
def failed(error):
    from werkzeug.exceptions import HTTPException
    if isinstance(error,HTTPException):return jsonify(error=error.name),error.code
    app.logger.warning('Terminal operation failed: %s',type(error).__name__)
    return jsonify(error='The operation could not be confirmed. Inspect the database before repeating a write.'),503

@app.get('/healthz')
def health():return 'ok'

@app.get('/')
def home():
    if 'csrf' not in session:session['csrf']=secrets.token_urlsafe(32)
    if 'browser' not in session:session['browser']=secrets.token_urlsafe(32)
    session.pop('sid',None)  # upgrade from the former browser-wide authentication binding
    return render_template('terminal.html',csrf=session['csrf'])

def tab_key():
    tab=request.headers.get('X-Terminal-Tab','')
    if not re.fullmatch('[0-9a-f]{32}',tab):raise Problem(400,'Missing or invalid tab context. Refresh this page.')
    return tab

def bound_session(browser,tab):
    # Caller holds GLOBAL. A tab identifier alone is never authentication.
    return next((value for value in SESSIONS.values() if value.browser==browser and value.tab==tab),None) if browser else None

def current():
    tab=tab_key()
    with GLOBAL:value=bound_session(session.get('browser'),tab)
    if not value or value.closed:raise Problem(401,'Sign in to continue.')
    return value

@app.get('/api/state')
def state():
    try:
        value=current()
        with value.lock:value.authorize()
        return jsonify(authenticated=True,role=value.role,csrf=session.get('csrf'))
    except Problem as error:
        if error.status!=401:raise
        return jsonify(authenticated=False,csrf=session.get('csrf'))

@app.post('/api/login')
def login():
    tab=tab_key();browser=session.get('browser')
    if not browser:raise Problem(400,'Refresh this page before signing in.')
    data=request.get_json(silent=True)
    if not isinstance(data,dict) or set(data)!={'username','password'}:raise Problem(400,'Supply username and password.')
    role,password=data['username'],data['password']
    if not isinstance(role,str) or role not in ROLES or not isinstance(password,str) or not 1<=len(password)<=256:raise Problem(401,'Invalid username or password.')
    now=time.time()
    with GLOBAL:
        attempts=[t for t in ATTEMPTS.get(role,[]) if now-t<60];ATTEMPTS[role]=attempts+[now]
        if len(attempts)>=5:raise Problem(429,'Too many sign-in attempts. Wait before trying again.')
        if len(SESSIONS)>=16:raise Problem(503,'Session capacity reached. Try again later.')
    vault=Vault()
    try:response=vault.call('POST','auth/userpass/login/'+role,{'password':password})
    except Problem as error:
        if error.status==401:
            ledger.record(role,'login rejected','Vault refused username/password authentication')
            raise Problem(401,'Invalid credentials or account unavailable.') from None
        raise
    if (response.get('auth') or {}).get('mfa_requirement'):
        raise Problem(503,'Vault still enforces real MFA. An operator must run python3 terminal/manage.py mfa-off in SSH before password-only login can work.')
    auth=response.get('auth',{});vault.token=auth.get('client_token','')
    if not vault.token or auth.get('metadata',{}).get('username')!=role or set(auth.get('policies',[]))!={'terminal-'+role} or auth.get('identity_policies') or not 0<int(auth.get('lease_duration',0))<=900:
        try:vault.revoke()
        except Problem:pass
        raise Problem(503,'Vault account policy configuration is invalid.')
    value=Terminal(role,vault,auth['lease_duration'])
    value.browser=browser;value.tab=tab
    try:
        value.audit('login accepted','Native Vault username/password validated; matching role policy verified')
        banner=value.connect()
    except Exception:value.close();raise
    with GLOBAL:
        old=bound_session(browser,tab)
        full=len(SESSIONS)>=16 and old is None
        if not full:
            if old:SESSIONS.pop(old.id,None)
            SESSIONS[value.id]=value
    if full:
        value.close();raise Problem(503,'Session capacity reached. Try again later.')
    if old:
        with old.lock:old.close()
    # Keep only the browser context/CSRF in the HttpOnly signed cookie. Rotating it
    # on a per-tab login would invalidate the other tabs' concurrent sessions.
    return jsonify(authenticated=True,role=role,csrf=session['csrf'],output='Vault authentication accepted for '+role+' ('+ROLES[role]+').\n'+banner)

@app.post('/api/admin/logs')
def admin_logs():
    value=current()
    with value.lock:
        value.authorize()
        if value.role!='admin':raise Problem(403,'Administrator access required.')
        try:result=ledger.admin_logs(request.get_json(silent=True))
        except ValueError as error:raise Problem(400,str(error)) from None
        value.touched=time.time()
    return jsonify(result)

@app.post('/api/sql')
def sql():
    data=request.get_json(silent=True)
    if not isinstance(data,dict) or set(data)!={'query','request_id'}:raise Problem(400,'Supply SQL and operation ID.')
    value=current()
    if not value.lock.acquire(blocking=False):raise Problem(409,'A command is already running for this session.')
    try:result=value.run(data['query'],data['request_id'])
    finally:value.lock.release()
    if result.get('logout'):
        with GLOBAL:SESSIONS.pop(value.id,None)
        result['csrf']=session['csrf']
    return jsonify(result)

def cleanup():
    while True:
        time.sleep(10);now=time.time()
        with GLOBAL:items=list(SESSIONS.items());pending=[PENDING.popleft() for _ in range(min(8,len(PENDING)))]
        for sid,value in items:
            if not value.lock.acquire(blocking=False):continue
            try:
                if now>=value.deadline or now-value.touched>=300 or value.closed:
                    value.close()
                    with GLOBAL:SESSIONS.pop(sid,None)
                elif now>=value.db_deadline:value.disconnect()
            finally:value.lock.release()
        for vault,deadline in pending:
            if now>=deadline:continue
            try:vault.revoke()
            except Problem:
                with GLOBAL:
                    if len(PENDING)<64:PENDING.append((vault,deadline))

threading.Thread(target=cleanup,daemon=True).start()
