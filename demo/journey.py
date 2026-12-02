"""Two real business journeys backed by existing Vault and PostgreSQL identities."""
import csv
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from pglast import ast as pg_ast, parse_sql
from pglast.parser import ParseError

import engine

ROLES = {
    'analyst': {'title': 'Sales analyst', 'persona': 'Meryem', 'group': 'analyst_ro'},
    'app': {'title': 'Order manager', 'persona': 'Bilal', 'group': 'app_rw'},
}
SQL_SLOTS=threading.BoundedSemaphore(2)
ORDERS_SQL = '''SELECT o.id, c.full_name AS customer, c.city, o.product,
 o.amount_mad, o.created_at FROM orders o JOIN customers c ON c.id=o.customer_id
 ORDER BY o.id DESC LIMIT 20'''
CUSTOMERS_SQL = 'SELECT id, full_name, city FROM customers ORDER BY id LIMIT 50'
REPORT_SQL = '''SELECT c.city, count(o.id) AS order_count,
 COALESCE(sum(o.amount_mad),0) AS total_mad FROM customers c
 LEFT JOIN orders o ON o.customer_id=c.id GROUP BY c.city ORDER BY total_mad DESC'''
INSERT_SQL = '''INSERT INTO orders(customer_id,product,amount_mad)
 VALUES (%s,%s,%s) RETURNING id,product,amount_mad'''
UPDATE_SQL = '''UPDATE orders SET product=%s,amount_mad=%s WHERE id=%s
 RETURNING id,product,amount_mad'''


class JourneyError(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message
        super().__init__(message)


def utc(stamp):
    return datetime.fromtimestamp(stamp, timezone.utc).isoformat(timespec='seconds')


def values(row):
    return [value.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M UTC') if isinstance(value,datetime)
            else value if value is None or isinstance(value, (bool, int, float)) else str(value) for value in row]


def amount(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,6}(\.[0-9]{1,2})?', value):
        raise JourneyError(400, 'Enter a price from 0.01 to 100000.00 MAD with at most two decimal places.')
    try:
        result = Decimal(value)
    except InvalidOperation:
        raise JourneyError(400, 'The price is invalid.') from None
    if not Decimal('.01') <= result <= Decimal('100000'):
        raise JourneyError(400, 'The price must be from 0.01 to 100000.00 MAD.')
    return result


def integer(value):
    if not isinstance(value, str) or not re.fullmatch(r'[1-9][0-9]{0,8}', value):
        raise JourneyError(400, 'Choose a valid record ID.')
    return int(value)


def product(value):
    if not isinstance(value, str) or not 2 <= len(value.strip()) <= 70 or any(ord(c)<32 for c in value):
        raise JourneyError(400, 'Product names must contain 2–70 printable characters.')
    return value.strip()


class WorkSession:
    def __init__(self, broker, owner, role, clock):
        self.id, self.owner, self.role = uuid.uuid4().hex, owner, role
        self.clock = clock
        self.started = clock()
        self.lock = threading.RLock()
        self.actor = engine.Identity(broker, role, self.id)
        self.token_fingerprint = hashlib.sha256(self.actor.vault.token.encode()).hexdigest()[:12]
        self.state, self.expires = 'authenticated', self.started + 300
        self.initial_lease = self.granted_lease = None
        self.renewal = 'not_requested'
        self.last_seen = self.started
        self.timeline, self.created_ids = [], []
        self.tables = {}
        self.tls, self.reconnect, self.monitor = None, None, None
        self.receipts = {}
        self.revoke_verified_at = None
        self.stolen=None
        self.incident_proofs={}
        self.last_query=None
        self.query_history=[]
        self.query_receipts={}
        self.event('AppRole authentication', 'POST auth/approle/login',
                   'Vault issued a token for the %s AppRole. SecretID is single-use.' % role)

    def event(self, title, operation, detail):
        self.timeline.append({'time': utc(self.clock()), 'title': title, 'operation': operation, 'detail': detail})
        self.timeline = self.timeline[-60:]

    def public(self):
        if self.state in ('authenticated','active') and self.clock() >= self.expires:
            self.state = 'expired'
        secret = self.actor.secret or {}
        result=dict(id=self.id, role=self.role, profile=ROLES[self.role], state=self.state,
                    token_fingerprint=self.token_fingerprint,
                    username=secret.get('data',{}).get('username'), password_generated=bool(secret),
                    initial_lease=self.initial_lease, granted_lease=self.granted_lease,
                    renewal=self.renewal, expires_at=utc(self.expires),
                    remaining=max(0,int(self.expires-self.clock())) if self.state in ('authenticated','active') else 0,
                    timeline=self.timeline, tables=self.tables, tls=self.tls,
                    created_ids=self.created_ids, reconnect=self.reconnect, monitoring=self.monitor,
                    revoke_verified_at=self.revoke_verified_at,last_query=self.last_query,
                    query_history=self.query_history,incident=self.incident_proofs)
        return self.scrub(result)

    def scrub(self,value):
        if isinstance(value,str):
            for secret in [self.actor.vault.token,(self.actor.secret or {}).get('data',{}).get('password'),(self.stolen or {}).get('password')]:
                if secret:value=value.replace(secret,'[secret hidden]')
            return value
        if isinstance(value,dict):return {k:self.scrub(v) for k,v in value.items()}
        if isinstance(value,(list,tuple)):return [self.scrub(v) for v in value]
        return value

    def reveal(self,field):
        if self.public()['state']=='closed':raise JourneyError(409,'This command-centre session has closed.')
        if field=='vault_token':value=self.actor.vault.token
        elif field=='db_password':value=(self.actor.secret or {}).get('data',{}).get('password')
        else:raise JourneyError(400,'Choose the Vault token or database password.')
        if not value:raise JourneyError(409,'This credential has not been issued yet.')
        return {'field':field,'value':value}

    def execute_sql(self,payload,stolen=False):
        self.require_active()
        if set(payload)!={'query','mode','request_id'}:raise JourneyError(400,'Supply SQL, transaction mode and operation ID.')
        query,mode,request_id=payload['query'],payload['mode'],payload['request_id']
        if not isinstance(query,str) or not query.strip() or len(query.encode('utf-8'))>8000:
            raise JourneyError(400,'Enter one SQL statement, up to 8000 UTF-8 bytes.')
        if mode not in ('commit','preview'):raise JourneyError(400,'Choose Commit or Preview.')
        if not isinstance(request_id,str) or not re.fullmatch('[0-9a-f]{32}',request_id):
            raise JourneyError(400,'Refresh the SQL editor before running this operation.')
        try:statements=parse_sql(query)
        except (ParseError,RecursionError,ValueError):
            raise JourneyError(400,'PostgreSQL could not parse the SQL. Correct the statement before running it.') from None
        if len(statements)!=1:raise JourneyError(400,'Run one SQL statement at a time.')
        if isinstance(statements[0].stmt,(pg_ast.TransactionStmt,pg_ast.DoStmt,pg_ast.CallStmt)):
            raise JourneyError(400,'Use the Commit/Preview selector. Transaction commands and procedural scripts are not supported in this editor.')
        signature=hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()
        prior=self.query_receipts.get(request_id)
        if prior:
            if prior['signature']!=signature:raise JourneyError(409,'This operation ID belongs to a different SQL submission.')
            if prior['state']!='done':raise JourneyError(409,'The earlier operation is unconfirmed. Inspect the database before submitting a new write.')
            self.last_query=prior['result']
            return self.public()
        if len(self.query_receipts)>=40:raise JourneyError(429,'Start a new session after 40 editor operations.')
        if not SQL_SLOTS.acquire(blocking=False):raise JourneyError(429,'Both SQL workers are busy. Wait briefly and try again.')
        self.query_receipts[request_id]={'signature':signature,'state':'running'}
        record={'id':request_id,'query':query,'mode':mode,'time':utc(self.clock()),'status':'running',
                'columns':[],'rows':[],'affected':None,'truncated':False,'sqlstate':None,'message':''}
        started=time.monotonic();connection=None;deadline=None;finished=threading.Event();cancelled=threading.Event();committing=False
        try:
            if stolen:
                if not self.stolen:raise JourneyError(409,'Capture a credential first.')
                connection=self.actor.connect(user=self.stolen['username'],password=self.stolen['password'],
                                              application_name='web-demo-stolen:'+self.id[:12])
            else:connection=self.actor.connect()
            connection.autocommit=False
            with connection.cursor() as cursor:
                cursor.execute("SET LOCAL statement_timeout='5s'")
                cursor.execute("SET LOCAL lock_timeout='2s'")
                cursor.execute('SELECT ssl,version,cipher FROM pg_stat_ssl WHERE pid=pg_backend_pid()')
                transport=cursor.fetchone()
                if not transport or not transport[0]:raise JourneyError(503,'TLS was not confirmed; SQL execution stopped.')
                self.tls={'verified':True,'version':transport[1],'cipher':transport[2],
                          'sslmode':'verify-full','server':engine.PGHOST,'checked_at':utc(self.clock())}
                def cancel_query():
                    if not finished.is_set():
                        cancelled.set()
                        try:connection.cancel()
                        except Exception:pass
                deadline=threading.Timer(6,cancel_query);deadline.daemon=True;deadline.start()
                cursor.execute(query)
                record['affected']=cursor.rowcount
                record['command']=cursor.statusmessage
                if cursor.description:
                    record['columns']=[str(column[0]) for column in cursor.description[:30]]
                    fetched=cursor.fetchmany(51)
                    record['truncated']=len(fetched)>50 or len(cursor.description)>30
                    budget=60000
                    for row in fetched[:50]:
                        rendered=[]
                        for cell in values(row[:30]):
                            if isinstance(cell,str) and len(cell)>1200:cell=cell[:1200]+'…';record['truncated']=True
                            budget-=len(str(cell))
                            rendered.append(cell)
                        if budget<0:record['truncated']=True;break
                        record['rows'].append(rendered)
                finished.set();deadline.cancel();deadline.join(timeout=1)
                if cancelled.is_set():raise TimeoutError('Query deadline reached')
            if mode=='commit':
                committing=True;connection.commit();committing=False
                record['transaction']='committed'
            else:
                connection.rollback();record['transaction']='rolled_back'
            record['status']='success'
            record['message']='PostgreSQL accepted the statement. '+('The transaction was committed.' if mode=='commit' else 'Transactional changes were rolled back.')
        except Exception as error:
            code=getattr(error,'pgcode',None)
            record['sqlstate']=code
            if committing:
                record['status']='unconfirmed';record['message']='The commit outcome could not be confirmed. Inspect the database before submitting another write.'
            elif code=='42501':
                record['status']='denied';record['message']=getattr(getattr(error,'diag',None),'message_primary',None) or 'PostgreSQL denied this operation for the current role.'
            elif code in ('57014','55P03') or isinstance(error,TimeoutError):
                record['status']='timeout';record['message']='The statement timed out or could not obtain its lock.'
            elif code and not str(code).startswith('08'):
                record['status']='sql_error';record['message']=getattr(getattr(error,'diag',None),'message_primary',None) or 'PostgreSQL rejected the SQL statement.'
            else:
                record['status']='connection_error';record['message']='The database operation could not complete. A connection failure is not a permission denial.'
            if connection:
                try:connection.rollback()
                except Exception:pass
        finally:
            finished.set()
            if deadline:deadline.cancel()
            if connection:
                try:connection.close()
                except Exception:pass
            SQL_SLOTS.release()
        record['duration_ms']=round((time.monotonic()-started)*1000)
        record=self.scrub(record)
        self.last_query=record
        self.query_history.append({key:record.get(key) for key in ('id','time','query','status','mode','duration_ms')})
        self.query_history=self.query_history[-10:]
        self.query_receipts[request_id].update(state='uncertain' if record['status']=='unconfirmed' else 'done',result=record)
        self.event('SQL editor: '+record['status'],record['query'][:1000],record['message'][:400])
        return self.public()

    def incident_action(self,action):
        queries={
            'legitimate':('SELECT id, full_name, city FROM customers LIMIT 2','success',False),
            'stolen-read':('SELECT id, product, amount_mad FROM orders ORDER BY id LIMIT 2','success',True),
            'protected':('SELECT id, national_id FROM customers LIMIT 2','denied',True),
            'tamper':('UPDATE orders SET amount_mad=amount_mad+1 WHERE id=(SELECT min(id) FROM orders) RETURNING id, amount_mad','denied',True),
            'manager-check':('SELECT current_user','success',False),
            'role-control':('UPDATE orders SET amount_mad=amount_mad+1 WHERE id=(SELECT min(id) FROM orders) RETURNING id, amount_mad','success',False),
        }
        if action in ('role-control','manager-check') and self.role!='app':raise JourneyError(400,'Use the independent manager identity for this comparison.')
        if action not in ('role-control','manager-check') and self.role!='analyst':raise JourneyError(400,'This incident follows the analyst credential.')
        if action in queries:
            query,expected,stolen=queries[action]
            if stolen and not self.stolen:raise JourneyError(409,'Simulate credential theft before using the captured account.')
            result=self.execute_sql({'query':query,'mode':'preview','request_id':uuid.uuid4().hex},stolen=stolen)['last_query']
            matched=result['status']==expected and (expected!='denied' or result['sqlstate']=='42501')
            self.incident_proofs[action]={'expected':expected,'matched':matched,'result':result,'time':utc(self.clock())}
        elif action in ('capture','expiry-baseline'):
            self.require_active()
            result=self.execute_sql({'query':'SELECT current_user','mode':'preview','request_id':uuid.uuid4().hex})['last_query']
            if result['status']!='success':raise JourneyError(409,'A successful connection is required before capturing the credential.')
            self.stolen=dict(self.actor.secret['data'])
            self.incident_proofs[action]={'matched':True,'username':self.stolen['username'],'time':utc(self.clock()),
                                         'message':'An exact copy of this temporary database credential is held server-side. No new identity is issued.'}
            self.event('Simulated credential theft','Copy issued database username/password in runner memory','Controlled simulation: no actual theft or external attacker.')
        elif action=='contain':
            if not self.stolen:raise JourneyError(409,'Capture the account before containment.')
            baseline=self.execute_sql({'query':'SELECT current_user','mode':'preview','request_id':uuid.uuid4().hex},stolen=True)['last_query']
            if baseline['status']!='success' or not baseline['rows'] or baseline['rows'][0][0]!=self.stolen['username']:
                raise JourneyError(409,'The captured credential did not pass its pre-revocation positive control. Containment was not performed.')
            self.revoke()
            self.incident_proofs['contain']={'matched':True,'time':utc(self.clock()),'message':'A fresh connection succeeded before Vault accepted token revocation. Check the captured credential next.'}
        elif action in ('retry-stolen','expiry-check'):
            if not self.stolen:raise JourneyError(409,'No captured credential is available.')
            if action=='retry-stolen' and (self.state!='revoked' or not self.revoke_verified_at):
                raise JourneyError(409,'Explicitly revoke the account before proving containment.')
            if action=='expiry-check':
                if self.actor.revoked:raise JourneyError(409,'Cleanup already revoked this token. Start a fresh short lease to demonstrate natural expiry separately.')
                self.public()
                if self.state!='expired':raise JourneyError(409,'Wait for this separate short lease to expire; do not revoke it manually.')
            probe={'matched':False,'username':self.stolen['username'],'time':utc(self.clock()),'sqlstate':None}
            try:
                connection=self.actor.connect(user=self.stolen['username'],password=self.stolen['password'],
                                              application_name='web-demo-stolen:'+self.id[:12])
                connection.close();probe.update(outcome='accepted',message='The captured credential still connects. Blocking has not been proven.')
            except Exception as error:
                refused=getattr(error,'pgcode',None) in ('28P01','28000') or engine.authentication_failure(error)
                probe.update(matched=refused,outcome='refused' if refused else 'inconclusive',sqlstate=getattr(error,'pgcode',None),
                             message='PostgreSQL refused a new login with the exact captured username/password.' if refused else 'Connection failed for an unrelated reason. This is not proof of a security control.')
            self.incident_proofs[action]=probe
        else:raise JourneyError(404,'Unknown incident stage.')
        return self.public()

    def require_active(self):
        if self.public()['state'] != 'active':
            raise JourneyError(409, 'Database access is not active. Request credentials, or begin a new session after expiry.')

    def sql(self, statements, write=False):
        self.require_active()
        connection = self.actor.connect()
        try:
            connection.autocommit = False
            with connection.cursor() as cursor:
                cursor.execute("SET LOCAL statement_timeout='5s'")
                cursor.execute('SELECT ssl,version,cipher FROM pg_stat_ssl WHERE pid=pg_backend_pid()')
                transport = cursor.fetchone()
                if not transport or not transport[0]:
                    raise JourneyError(503,'The database connection did not confirm TLS; the operation was stopped.')
                self.tls = {'verified':True,'version':transport[1],'cipher':transport[2],
                            'sslmode':'verify-full','server':engine.PGHOST}
                tables = []
                for statement, parameters in statements:
                    cursor.execute(statement, parameters)
                    columns=[column[0] for column in cursor.description] if cursor.description else []
                    tables.append({'columns':columns,'rows':[values(row) for row in cursor.fetchmany(50)] if columns else []})
            if write:
                connection.commit()
            else:
                connection.rollback()
            return tables
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def provision(self, seconds):
        if self.state == 'active':
            return self.public()  # A retry does not issue another username.
        if self.public()['state'] != 'authenticated':
            raise JourneyError(409,'Start a fresh AppRole session before requesting credentials.')
        secret = self.actor.credentials()
        data = secret.get('data',{})
        if not isinstance(data.get('username'),str) or not isinstance(data.get('password'),str):
            raise JourneyError(503,'Vault did not return valid database credentials.')
        self.initial_lease = self.granted_lease = int(secret['lease_duration'])
        if not 1 <= self.initial_lease <= 300:
            raise JourneyError(503,'The database lease is outside the bounded demonstration duration.')
        self.event('Temporary database account', 'GET database/creds/'+self.role,
                   'A unique username and password were issued. Initial lease: %s seconds.' % self.initial_lease)
        if seconds == 180:
            try:
                renewed = self.actor.vault.call('POST','sys/leases/renew',
                                               {'lease_id':secret['lease_id'],'increment':180})
                granted = int(renewed['lease_duration'])
                if not 1 <= granted <= 300:
                    raise JourneyError(503,'The renewed lease is outside the bounded demonstration duration.')
                self.granted_lease, self.renewal = granted, 'granted'
                self.event('Presentation lease renewal','POST sys/leases/renew',
                           'Requested 180 seconds for this same credential. Vault granted %s seconds.' % granted)
            except engine.VaultError as error:
                if error.status != 403:
                    raise
                self.renewal = 'not_permitted'
                self.event('Original lease retained','POST sys/leases/renew',
                           'Renewal was not permitted; the original %s-second lease remains in effect.' % self.initial_lease)
        self.state='active'
        self.expires=min(self.started+295,self.clock()+self.granted_lease)
        return self.public()

    def load_work(self, report=False):
        statements=[(ORDERS_SQL,None),(CUSTOMERS_SQL,None)]
        if report:
            if self.role != 'analyst':
                raise JourneyError(403,'The sales report belongs to the analyst workspace.')
            statements.append((REPORT_SQL,None))
        result=self.sql(statements)
        self.tables.update(orders=result[0],customers=result[1])
        if report:self.tables['report']=result[2]
        self.event('Sales report opened' if report else 'Workspace loaded',
                   REPORT_SQL if report else ORDERS_SQL,
                   'Authorized reads completed through a new verified-TLS connection.')
        return self.public()

    def save_order(self, payload, update=False):
        if self.role != 'app':
            raise JourneyError(403,'Analysts have a read-only workspace. Use the order-manager profile to change orders.')
        self.require_active()
        request_id=payload.get('request_id')
        if not isinstance(request_id,str) or not re.fullmatch('[0-9a-f]{32}',request_id):
            raise JourneyError(400,'Refresh the form before saving an order.')
        expected={'request_id','product','amount','order_id' if update else 'customer_id'}
        if set(payload)!=expected:
            raise JourneyError(400,'The order form contains unexpected fields.')
        signature=hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()
        if request_id in self.receipts:
            receipt=self.receipts[request_id]
            if receipt['signature']!=signature:
                raise JourneyError(409,'This operation ID was already used for a different submission.')
            if receipt['state']!='done':
                raise JourneyError(409,'The earlier save could not be confirmed. Inspect the orders before submitting another save.')
            return self.public()
        if len(self.receipts)>=20:
            raise JourneyError(429,'This presentation session has reached its 20-save limit.')
        name,price=product(payload['product']),amount(payload['amount'])
        if update:
            record=integer(payload['order_id'])
            if record not in self.created_ids:
                raise JourneyError(403,'Only orders created in this demonstration session can be edited through this interface.')
            query,parameters=UPDATE_SQL,('Demo — '+name,price,record)
        else:
            record=integer(payload['customer_id'])
            allowed={int(row[0]) for row in self.tables.get('customers',{}).get('rows',[])}
            if record not in allowed:
                raise JourneyError(400,'Load the workspace and choose a customer from its list.')
            query,parameters=INSERT_SQL,(record,'Demo — '+name,price)
        self.receipts[request_id]={'signature':signature,'state':'pending'}
        try:
            output=self.sql([(query,parameters)],write=True)[0]
            if not output['rows']:
                raise JourneyError(409,'No order was changed. Inspect the current records.')
            changed_id=int(output['rows'][0][0])
            if not update:self.created_ids.append(changed_id)
            self.receipts[request_id]['state']='done'
            self.event('Order updated' if update else 'Order created',query,
                       'Order #%s was committed to the lab database. SQL parameters were bound separately.' % changed_id)
            self.tables['saved_order']=output
            # A failed refresh never repeats a committed write.
            try:self.tables['orders']=self.sql([(ORDERS_SQL,None)])[0]
            except Exception:self.event('Order list refresh pending',ORDERS_SQL,'The save completed; reload the list to see the latest rows.')
            return self.public()
        except Exception:
            if self.receipts[request_id]['state']!='done':self.receipts[request_id]['state']='uncertain'
            raise

    def evidence(self):
        username=(self.actor.secret or {}).get('data',{}).get('username')
        if not username:
            raise JourneyError(409,'Request database credentials and open the workspace first.')
        rows=[row for row in engine.log_records() if row.get('user')==username]
        audit,failures=[],[]
        for row in rows:
            message=row.get('message','')
            if message.startswith('AUDIT: SESSION,'):
                try:
                    fields=next(csv.reader([message[len('AUDIT: '):]]))
                    if len(fields)>=8:
                        audit.append({'time':row.get('timestamp'),'identity':username,'class':fields[3],
                                      'command':fields[4],'object':fields[6], 'sql':fields[7][:350],'application':row.get('application_name')})
                except (csv.Error,StopIteration):pass
            elif row.get('error_severity') in ('ERROR','FATAL','PANIC'):
                failures.append({'time':row.get('timestamp'),'identity':username,
                                 'severity':row.get('error_severity'),'message':message[:250],'application':row.get('application_name')})
        return {'username':username,'audit':audit[-15:][::-1],'errors':failures[-5:][::-1],
                'found':bool(audit),'note':'Only actual JSON log records for this temporary username are shown.'}

    def monitor_report(self):
        username=(self.actor.secret or {}).get('data',{}).get('username')
        if not username:raise JourneyError(409,'Open the workspace before requesting a monitoring report.')
        rows=[row for row in engine.log_records() if row.get('user')==username]
        if not rows:
            raise JourneyError(409,'Matching logs have not appeared yet. Refresh audit evidence and try again.')
        process=subprocess.run([sys.executable,os.path.join(os.path.dirname(__file__),'monitor.py'),'--minutes','5'],
                               input=''.join(json.dumps(row)+'\n' for row in rows),text=True,capture_output=True,timeout=12)
        if process.returncode not in (0,1):
            raise JourneyError(503,'The monitoring parser could not complete this report.')
        self.monitor={'exit_code':process.returncode,'output':process.stdout[:6000],
                      'note':'On-demand evaluation using the configured default hours and SELECT threshold. An alert needs interpretation.'}
        return self.public()

    def revoke(self):
        self.require_active()
        # A fresh successful connection immediately before revocation distinguishes it from natural expiry.
        check=self.sql([('SELECT current_user',None)])[0]
        username=self.actor.credentials()['data']['username']
        if not check['rows'] or check['rows'][0][0]!=username:
            raise JourneyError(503,'The pre-revocation identity check did not match.')
        self.actor.revoke()
        self.state='revoked'
        self.revoke_verified_at=utc(self.clock())
        self.event('Work session ended','POST auth/token/revoke-self',
                   'A fresh database login succeeded immediately beforehand. Vault then accepted revocation of this token and its leases.')
        return self.public()

    def reconnect_old(self):
        if self.state!='revoked' or not self.revoke_verified_at:
            raise JourneyError(409,'Explicitly revoke an active session before retrying the old credentials.')
        try:
            connection=self.actor.connect()  # cached username/password, no new credential request
            connection.close()
            self.reconnect={'outcome':'accepted','message':'The old credential still connected. Revocation is not demonstrated; inspect the server.'}
        except Exception as error:
            rejected=(getattr(error,'pgcode',None) in ('28P01','28000') or engine.authentication_failure(error))
            self.reconnect={'outcome':'blocked' if rejected else 'error',
                            'message':'A new login with the exact previous username and password was refused.' if rejected
                            else 'The reconnect failed for an unrelated reason; revocation is not proven.'}
        self.event('Previous account retried','New PostgreSQL connection using the cached credential',self.reconnect['message'])
        return self.public()

    def close(self):
        if not self.actor.revoked:
            try:
                self.actor.revoke()
            except engine.VaultError as error:
                if error.status not in (403,404) or self.public()['state']!='expired':
                    raise
                self.event('Expired browser session closed','Close local work-session reference',
                           'The expired token could no longer revoke itself. Finite Vault/database TTLs remain the cleanup fallback; this is not a revocation proof.')
        self.state='closed'


class JourneyService:
    def __init__(self, broker, clock=time.time):
        self.broker,self.clock=broker,clock
        self.sessions={}
        self.lock=threading.RLock()

    def login(self, owner, role):
        if role not in ROLES:raise JourneyError(400,'Choose one of the two business profiles.')
        if not isinstance(owner,str) or not re.fullmatch('[0-9a-f]{64}',owner):
            raise JourneyError(400,'Invalid browser-session binding.')
        with self.lock:
            if len(self.sessions)>=32:raise JourneyError(429,'Session capacity reached. Wait for old sessions to expire.')
            for existing in self.sessions.values():
                if existing.owner==owner and existing.role==role and existing.public()['state'] in ('authenticated','active'):
                    raise JourneyError(409,'This person already has an active session. End it before requesting a new one.')
            work=WorkSession(self.broker,owner,role,self.clock)
            self.sessions[work.id]=work
            return work.public()

    def get(self, session_id, owner):
        with self.lock:
            work=self.sessions.get(session_id)
        if not work or not isinstance(owner,str) or not secrets_compare(work.owner,owner):
            raise JourneyError(404,'Work session not found. It may have expired or the runner restarted.')
        return work

    def reap(self):
        with self.lock:
            entries=list(self.sessions.items())
        for session_id,work in entries:
            with work.lock:
                age=self.clock()-work.started
                if age>=300 and not work.actor.revoked:
                    try:work.actor.revoke()
                    except Exception:pass  # Existing Vault token and database max TTLs remain finite.
                    if work.state!='revoked':work.state='expired'
                if age>=600:
                    with self.lock:self.sessions.pop(session_id,None)


def secrets_compare(left,right):
    import hmac
    return hmac.compare_digest(left.encode(),right.encode())
