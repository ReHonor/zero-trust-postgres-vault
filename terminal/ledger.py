"""Account-scoped application ledger and separately labelled PostgreSQL evidence."""
import csv,json,os,re,sqlite3,threading,time
from datetime import datetime,timezone
from contextlib import contextmanager
from pathlib import Path
LOCK=threading.RLock()
DB=os.getenv('TERMINAL_AUDIT_DB','/audit/events.sqlite')
PGLOG=os.getenv('LOG_DIR','/var/log/pg')

@contextmanager
def connection():
    conn=sqlite3.connect(DB,timeout=3)
    conn.execute('CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,stamp REAL NOT NULL,role TEXT NOT NULL,kind TEXT NOT NULL,dbuser TEXT,detail TEXT NOT NULL)')
    conn.execute('CREATE INDEX IF NOT EXISTS events_account ON events(role,id)')
    columns={row[1] for row in conn.execute('PRAGMA table_info(events)')}
    for name in ('action','sqlstate'):
        if name not in columns:conn.execute('ALTER TABLE events ADD COLUMN '+name+" TEXT NOT NULL DEFAULT ''")
    try:
        with conn:yield conn
    finally:conn.close()

def record(role,kind,detail='',dbuser=None,action='',sqlstate=''):
    with LOCK,connection() as conn:
        conn.execute('INSERT INTO events(stamp,role,kind,dbuser,detail,action,sqlstate) VALUES(?,?,?,?,?,?,?)',(time.time(),role,kind,dbuser,str(detail)[:1800],action,sqlstate))
        conn.execute('DELETE FROM events WHERE stamp<? OR id<(SELECT COALESCE(max(id),0)-10000 FROM events)',(time.time()-7*86400,))

def evidence(role):
    with LOCK,connection() as conn:
        rows=conn.execute('SELECT stamp,kind,dbuser,detail FROM events WHERE role=? ORDER BY id DESC LIMIT 20',(role,)).fetchall()
        users={row[0] for row in conn.execute('SELECT DISTINCT dbuser FROM events WHERE role=? AND dbuser IS NOT NULL',(role,))}
    lines=['APPLICATION LEDGER / this account only (server-recorded outcomes, not native Vault or pgAudit records)']
    for stamp,kind,user,detail in reversed(rows):
        lines.append(time.strftime('%Y-%m-%d %H:%M:%S UTC',time.gmtime(stamp))+' | '+kind+' | '+(user or role)+' | '+detail)
    lines.append("\nPOSTGRESQL JSON LOG / actual records for this account's issued usernames")
    logs=[];available=False
    try:
        files=sorted(Path(PGLOG).glob('*.json'),key=lambda path:path.stat().st_mtime)[-2:]
        available=bool(files)
        for path in files:
            with path.open('rb') as source:
                source.seek(max(0,path.stat().st_size-2000000));raw=source.read().decode('utf-8',errors='replace')
            for line in raw.splitlines():
                try:row=json.loads(line)
                except ValueError:continue
                if row.get('user') not in users:continue
                message=row.get('message','')
                if message.startswith('AUDIT: SESSION,'):
                    try:
                        fields=next(csv.reader([message[7:]]))
                        if len(fields)>=8:logs.append(str(row.get('timestamp',''))+' | '+row['user']+' | '+fields[3]+' '+fields[4]+' | '+fields[6]+' | '+fields[7][:700])
                    except (csv.Error,StopIteration):continue
                elif row.get('error_severity') in ('ERROR','FATAL','PANIC'):
                    logs.append(str(row.get('timestamp',''))+' | '+row['user']+' | '+row.get('state_code','')+' | '+message[:700])
    except OSError:available=False
    lines.extend(logs[-15:] if logs else ['No matching native database records in the scanned window.' if available else 'Database log files are not available here; no pgAudit result is inferred.'])
    return '\n'.join(lines)[:40000]


def safe_detail(value):
    text=str(value)
    if re.search(r'(?i)\bPASSWORD\b',text):return '[Password-related log text omitted]'
    return re.sub(r'\b(?:hvs|hvb|hvr|s)\.[A-Za-z0-9_-]{16,}', '[Vault token omitted]',text)[:1800]


def warning(kind,action='',sqlstate='',native_severity=''):
    """Explicit review rules. No inference of an attacker or incident certainty."""
    if sqlstate in ('28P01','28000') or kind=='login rejected':
        return 'Critical','Authentication refused; review for mistakes or unauthorized access.'
    if sqlstate=='42501' or kind=='SQL denied':
        return 'Critical','Permission denied; review the attempted access and intended role.'
    if native_severity=='PANIC':
        return 'Critical','PostgreSQL PANIC: server health requires urgent review.'
    if action in ('DropStmt','TruncateStmt','DeleteStmt','AlterRoleStmt','GrantRoleStmt','GrantStmt','DropRoleStmt','CREATE ROLE','ALTER ROLE','DROP ROLE','GRANT','REVOKE','DROP TABLE','DROP SCHEMA','DROP DATABASE','TRUNCATE TABLE','DELETE'):
        return 'Critical','Destructive or privilege-changing operation; may be authorized maintenance. Review transaction outcome.'
    return 'Normal','No configured critical rule matched; this does not certify the event as safe.'


def timestamp(text):
    if not isinstance(text,str) or len(text)>64:raise ValueError('Invalid UTC timestamp.')
    if not text:return None
    try:
        # PostgreSQL jsonlog uses +00 as well as +00:00 on different platforms.
        value=datetime.fromisoformat(text.replace('Z','+00:00'))
        if value.tzinfo is None:value=value.replace(tzinfo=timezone.utc)
        return value.timestamp()
    except (ValueError,OverflowError):raise ValueError('Invalid UTC timestamp.') from None


def admin_logs(filters):
    allowed={'severity','account','source','kind','from','to','search','offset'}
    if not isinstance(filters,dict) or set(filters)-allowed:raise ValueError('Invalid log filters.')
    for key in allowed-{'offset'}:
        if not isinstance(filters.get(key,''),str):raise ValueError('Log filters must be text.')
    severity=filters.get('severity','');account=filters.get('account','');source=filters.get('source','');kind=filters.get('kind','')
    if severity not in ('','Critical','Normal') or account not in ('','analyst','app','admin','monitor','other') or source not in ('','application','postgresql') or kind not in ('','authentication','sql','connection','logout','server'):
        raise ValueError('Unknown log filter.')
    search=filters.get('search','').strip().casefold()
    if len(search)>120:raise ValueError('Search is limited to 120 characters.')
    offset=filters.get('offset',0)
    if type(offset) is not int or not 0<=offset<=30000:raise ValueError('Invalid page offset.')
    lower=timestamp(filters.get('from',''));upper=timestamp(filters.get('to',''))
    if lower is not None and upper is not None and lower>upper:raise ValueError('From must precede To.')
    now=time.time();notices=[];events=[];mapping={}
    with LOCK,connection() as conn:
        rows=conn.execute('SELECT stamp,role,kind,dbuser,detail,action,sqlstate FROM events ORDER BY id DESC LIMIT 10000').fetchall()
    for stamp,role,event,user,detail,action,code in rows:
        if user:mapping[user]=role
        tag,reason=warning(event,action,code)
        category='sql' if event.startswith('SQL ') else ('authentication' if event.startswith('login ') else event)
        events.append(dict(stamp=stamp,account=role,dbuser=user or '',source='application',kind=category,event=event,
                           detail=safe_detail(detail),sqlstate=code,severity=tag,reason=reason))
    malformed=0;native_count=0
    try:
        files=sorted(Path(PGLOG).glob('*.json'),key=lambda path:path.stat().st_mtime)[-2:]
        if not files:notices.append('PostgreSQL JSON logs unavailable. No native pgAudit evidence is inferred.')
        for path in files:
            with path.open('rb') as file:
                size=path.stat().st_size;start=max(0,size-2000000);file.seek(start)
                if start:file.readline()  # drop a possibly partial first record
                raw=file.read(2000000).decode('utf-8',errors='replace')
            for line in raw.splitlines():
                try:
                    row=json.loads(line)
                    if not isinstance(row,dict):raise ValueError()
                    stamp=timestamp(row.get('timestamp',''))
                    if stamp is None:raise ValueError()
                    message=str(row.get('message',''));user=str(row.get('user',''));code=str(row.get('state_code',''))
                    action='';event=str(row.get('error_severity','LOG'));category='server';detail=message
                    if message.startswith('AUDIT: SESSION,'):
                        fields=next(csv.reader([message[7:]]))
                        if len(fields)<8:raise ValueError()
                        action=fields[4];event='pgAudit '+fields[3]+' '+action;category='sql'
                        detail=fields[6]+' | '+fields[7]
                    elif code.startswith('28'):category='authentication'
                    elif event=='ERROR':category='sql'
                    tag,reason=warning('',action,code,str(row.get('error_severity','')))
                    events.append(dict(stamp=stamp,account=mapping.get(user,'other'),dbuser=user,source='postgresql',kind=category,
                                       event=event,detail=safe_detail(detail),sqlstate=code,severity=tag,reason=reason))
                    native_count+=1
                except (ValueError,TypeError,csv.Error,StopIteration):malformed+=1
    except OSError:notices.append('PostgreSQL log files could not be fully read. Check log volume permissions.')
    if malformed:notices.append(str(malformed)+' malformed or incomplete native log records skipped.')
    notices.append('Bounded snapshot: up to 10,000 application events (7-day retention) and 2 MB from each of the two newest PostgreSQL JSON files. Native records may overlap application events; they are separate evidence, not unique incident counts.')
    notices.append('Unmapped database usernames appear as Other; account correlation uses retained issued-username records. Vault native audit logs are not included.')
    matched=[]
    for event in events:
        if severity and event['severity']!=severity:continue
        if account and event['account']!=account:continue
        if source and event['source']!=source:continue
        if kind and event['kind']!=kind:continue
        if lower is not None and event['stamp']<lower:continue
        if upper is not None and event['stamp']>upper:continue
        if search and search not in ' '.join(str(v) for v in event.values()).casefold():continue
        matched.append(event)
    matched.sort(key=lambda item:item['stamp'],reverse=True)
    counts={tag:sum(e['severity']==tag for e in matched) for tag in ('Critical','Normal')}
    page=matched[offset:offset+50]
    for event in page:
        event['time']=datetime.fromtimestamp(event.pop('stamp'),timezone.utc).isoformat(timespec='seconds')
    return {'events':page,'total':len(matched),'counts':counts,'offset':offset,'has_more':offset+50<len(matched),
            'notices':notices,'snapshot':datetime.fromtimestamp(now,timezone.utc).isoformat(timespec='seconds'),'native_records_scanned':native_count}
