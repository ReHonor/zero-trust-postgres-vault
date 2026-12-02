"""Behavioral security checks; live PostgreSQL/Vault integration is run separately."""
import os,time,unittest,tempfile,json
from pathlib import Path
from unittest.mock import patch,MagicMock
os.environ.setdefault('TERMINAL_SESSION_KEY','fixture-only-'+'x'*64)
os.environ.setdefault('TERMINAL_MFA_ID','00000000-0000-0000-0000-000000000000')
_TEST_DIR=tempfile.TemporaryDirectory(prefix='terminal-unit-',dir=os.getenv('TERMINAL_TEST_TMP'))
os.environ['TERMINAL_AUDIT_DB']=str(Path(_TEST_DIR.name)/'events.sqlite')
import app as web

class Tests(unittest.TestCase):
    def setUp(self):
        web.SESSIONS.clear();web.ATTEMPTS.clear();web.PENDING.clear()
        with web.ledger.connection() as conn:conn.execute('DELETE FROM events')
        self.client=web.app.test_client();self.client.environ_base['HTTP_X_TERMINAL_TAB']='a'*32;self.assertEqual(self.client.get('/').status_code,200)
        with self.client.session_transaction() as saved:self.csrf=saved['csrf']
    def post(self,path,data,origin='http://localhost',csrf=True,tab=None):
        headers={'Origin':origin}
        if csrf:headers['X-CSRF-Token']=self.csrf
        if tab is not None:headers['X-Terminal-Tab']=tab
        return self.client.post(path,json=data,headers=headers)
    def native_mfa(self,response):
        def call(method,path,data=None):
            return response if path.startswith('auth/userpass/login/') else {}
        return call
    def binding(self,role='analyst',tab='a'*32):
        vault=MagicMock();vault.token='fixture-vault-token'
        vault.call.return_value={'data':{'policies':['terminal-'+role]}}
        value=web.Terminal(role,vault,900);value.creds={'username':'v-fixture','password':'fixture-db-password'}
        value.db_deadline=time.time()+300;value.conn=MagicMock();value.conn.closed=0
        cursor=value.conn.cursor.return_value.__enter__.return_value
        cursor.description=[];cursor.statusmessage='INSERT 0 1'
        with self.client.session_transaction() as saved:value.browser=saved['browser']
        value.tab=tab;self.client.environ_base['HTTP_X_TERMINAL_TAB']=tab
        old=web.bound_session(value.browser,tab)
        if old:web.SESSIONS.pop(old.id,None)
        web.SESSIONS[value.id]=value
        return value,cursor
    def test_post_requires_csrf(self):
        self.assertEqual(self.post('/api/login',{'username':'admin','password':'example'},csrf=False).status_code,403)
    def test_cross_origin_including_null_refused(self):
        for origin in ['null','http://other.invalid']:
            self.assertEqual(self.post('/api/login',{'username':'admin','password':'example'},origin=origin).status_code,403)
    def test_host_is_loopback_only(self):
        self.assertEqual(self.client.get('/',headers={'Host':'public.invalid'}).status_code,403)
    def test_cookie_and_response_controls(self):
        client=web.app.test_client();response=client.get('/')
        for flag in ['HttpOnly','SameSite=Strict']:self.assertIn(flag,response.headers['Set-Cookie'])
        self.assertIn('no-store',response.headers['Cache-Control']);self.assertIn("default-src 'none'",response.headers['Content-Security-Policy'])
    def test_no_sql_without_real_session(self):
        self.assertEqual(self.post('/api/sql',{'query':'SELECT 1','request_id':'a'*32}).status_code,401)
    def test_browser_cannot_supply_another_role(self):
        self.binding()
        self.assertEqual(self.post('/api/sql',{'query':'SELECT 1','request_id':'a'*32,'role':'admin'}).status_code,400)
    def test_login_refuses_wrong_or_extra_vault_policy(self):
        for policies in [['terminal-admin'],['terminal-analyst','root'],['terminal-analyst','default']]:
            response={'auth':{'client_token':'fixture-token','policies':policies,'lease_duration':900,'metadata':{'username':'analyst'}}}
            with patch.object(web.Vault,'call',side_effect=self.native_mfa(response)),patch.object(web.Terminal,'connect') as connect:
                result=self.post('/api/login',{'username':'analyst','password':'example'})
            self.assertEqual(result.status_code,503);connect.assert_not_called()
    def test_login_refuses_mismatched_verified_username(self):
        response={'auth':{'client_token':'fixture-token','policies':['terminal-analyst'],'lease_duration':900,'metadata':{'username':'admin'}}}
        with patch.object(web.Vault,'call',side_effect=self.native_mfa(response)),patch.object(web.Terminal,'connect') as connect:
            self.assertEqual(self.post('/api/login',{'username':'analyst','password':'example'}).status_code,503)
        connect.assert_not_called()
    def test_successful_login_replaces_only_its_tab_and_revokes_old_session(self):
        old,cursor=self.binding();old_csrf=self.csrf;old_browser=old.browser
        response={'auth':{'client_token':'fixture-new-token','policies':['terminal-analyst'],'lease_duration':900,'metadata':{'username':'analyst'}}}
        with patch.object(web.Vault,'call',side_effect=self.native_mfa(response)),patch.object(web.Terminal,'connect',return_value='Connected'):
            result=self.post('/api/login',{'username':'analyst','password':'example'})
        self.assertEqual(result.status_code,200)
        with self.client.session_transaction() as saved:
            self.assertNotIn('sid',saved);self.assertEqual(saved['browser'],old_browser);self.assertEqual(saved['csrf'],old_csrf)
        self.assertTrue(old.closed);self.assertNotIn(old.id,web.SESSIONS)
    def test_token_policy_checked_before_sql(self):
        value,cursor=self.binding();value.vault.call.return_value={'data':{'policies':['terminal-admin']}}
        self.assertEqual(self.post('/api/sql',{'query':'SELECT 1','request_id':'a'*32}).status_code,401)
        cursor.execute.assert_not_called()
    def test_expired_token_and_idle_session_cannot_run(self):
        for field in ['deadline','touched']:
            value,cursor=self.binding();setattr(value,field,time.time()-1000)
            self.assertEqual(self.post('/api/sql',{'query':'SELECT 1','request_id':'a'*32}).status_code,401)
            cursor.execute.assert_not_called()
    def test_expired_database_lease_requires_explicit_reconnect(self):
        value,cursor=self.binding();value.db_deadline=time.time()-1
        result=self.post('/api/sql',{'query':'SELECT 1','request_id':'a'*32})
        self.assertEqual(result.status_code,409);cursor.execute.assert_not_called();value.conn=None
    def test_confirmed_write_is_not_replayed(self):
        value,cursor=self.binding();payload={'query':"INSERT INTO orders(customer_id,product,amount_mad) VALUES(1,'test',1)",'request_id':'a'*32}
        self.assertEqual(self.post('/api/sql',payload).status_code,200)
        self.assertEqual(self.post('/api/sql',payload).status_code,200)
        self.assertEqual(cursor.execute.call_count,1)
    def test_unknown_write_outcome_is_not_replayed(self):
        value,cursor=self.binding();cursor.execute.side_effect=OSError('unconfirmed connection')
        payload={'query':'SELECT 1','request_id':'a'*32}
        self.assertEqual(self.post('/api/sql',payload).get_json()['status'],'unconfirmed')
        self.assertEqual(self.post('/api/sql',payload).status_code,409)
        self.assertEqual(cursor.execute.call_count,1)
    def test_shell_and_multiple_statements_are_not_executed(self):
        value,cursor=self.binding()
        for query in ['\\! ls','SELECT 1; SELECT 2']:
            self.assertEqual(self.post('/api/sql',{'query':query,'request_id':'a'*32}).status_code,400)
        cursor.execute.assert_not_called()
    def test_sql_error_is_not_a_fabricated_permission_denial(self):
        value,cursor=self.binding();error=Exception('undefined table');error.pgcode='42P01';cursor.execute.side_effect=error
        result=self.post('/api/sql',{'query':'SELECT * FROM missing','request_id':'a'*32}).get_json()
        self.assertEqual(result['status'],'sql_error');self.assertEqual(result['sqlstate'],'42P01')
    def test_logout_invalidates_local_session_even_when_vault_unavailable(self):
        value,cursor=self.binding()
        def call(method,path,data=None):
            if path.endswith('revoke-self'):raise web.Problem(503,'offline')
            return {'data':{'policies':['terminal-analyst']}}
        value.vault.call.side_effect=call
        value.vault.revoke.side_effect=web.Problem(503,'offline')
        response=self.post('/api/sql',{'query':'\\logout','request_id':'a'*32})
        self.assertTrue(response.get_json()['logout']);self.assertTrue(value.closed)
        self.assertNotIn(value.id,web.SESSIONS);self.assertEqual(len(web.PENDING),1)

    def test_login_requires_only_username_and_password(self):
        response={'auth':{'client_token':'fixture-token','policies':['terminal-analyst'],'lease_duration':900,'metadata':{'username':'analyst'}}}
        with patch.object(web.Vault,'call',side_effect=self.native_mfa(response)),patch.object(web.Terminal,'connect',return_value='Connected'):
            result=self.post('/api/login',{'username':'analyst','password':'example'})
        self.assertEqual(result.status_code,200)
    def test_native_vault_mfa_cannot_be_bypassed_by_preview(self):
        response={'auth':{'mfa_requirement':{'mfa_request_id':'fixture'}}}
        with patch.object(web.Vault,'call',return_value=response) as call,patch.object(web.Terminal,'connect') as connect:
            result=self.post('/api/login',{'username':'analyst','password':'example'})
        self.assertEqual(result.status_code,503);connect.assert_not_called()
        self.assertFalse(any(c.args[1]=='sys/mfa/validate' for c in call.call_args_list))
    def test_preview_fields_are_not_part_of_login_contract(self):
        self.assertEqual(self.post('/api/login',{'username':'analyst','password':'example','mfa':True,'method':'email'}).status_code,400)
    def test_audit_is_bound_to_verified_account(self):
        value,cursor=self.binding()
        value.audit('SQL success','SELECT id FROM presentation.orders')
        web.ledger.record('app','SQL success','OTHER_ACCOUNT_DETAIL','v-other-account')
        result=self.post('/api/sql',{'query':'\\audit','request_id':'a'*32}).get_json()['output']
        self.assertIn('presentation.orders',result)
        self.assertNotIn('OTHER_ACCOUNT_DETAIL',result);self.assertNotIn('v-other-account',result)
        self.assertEqual(self.post('/api/sql',{'query':'\\audit app','request_id':'b'*32}).status_code,400)
    def test_pg_evidence_only_matches_issued_own_usernames(self):
        value,cursor=self.binding();value.audit('connection','TLS verified')
        folder=Path(_TEST_DIR.name)/'pglog';folder.mkdir(exist_ok=True)
        rows=[{'user':'v-fixture','message':'AUDIT: SESSION,1,1,READ,SELECT,TABLE,presentation.orders,SELECT id FROM presentation.orders,<not logged>'},
              {'user':'v-other-account','message':'AUDIT: SESSION,1,1,READ,SELECT,TABLE,PRIVATE_OTHER_OBJECT,other,<not logged>'}]
        (folder/'test.json').write_text('\n'.join(json.dumps(row) for row in rows))
        with patch.object(web.ledger,'PGLOG',str(folder)):
            output=web.ledger.evidence('analyst')
        self.assertIn('presentation.orders',output);self.assertNotIn('PRIVATE_OTHER_OBJECT',output)
    def test_audit_failure_does_not_prevent_local_close_and_revocation(self):
        value,cursor=self.binding()
        with patch.object(web.ledger,'record',side_effect=OSError('storage failed')):value.close()
        self.assertTrue(value.closed);value.vault.revoke.assert_called_once()
    def test_password_literals_and_cached_secrets_are_redacted(self):
        value,cursor=self.binding()
        output=value.redact("ALTER ROLE example PASSWORD 'new-private-password'; "+value.vault.token+' '+value.creds['password'])
        for secret in ['new-private-password',value.vault.token,value.creds['password']]:self.assertNotIn(secret,output)

    def test_password_related_sql_does_not_enter_ledger(self):
        value,cursor=self.binding()
        value.audit('SQL success',"ALTER ROLE example PASSWORD E'not-for-audit'")
        output=web.ledger.evidence('analyst')
        self.assertNotIn('not-for-audit',output);self.assertIn('Password-related SQL text omitted',output)

    def test_monitor_cannot_login_or_be_provisioned(self):
        from provision import ROLES
        self.assertEqual(set(ROLES),{'analyst','app','admin'})
        with patch.object(web.Vault,'call') as call:
            self.assertEqual(self.post('/api/login',{'username':'monitor','password':'example'}).status_code,401)
        call.assert_not_called()
    def test_admin_logs_require_live_admin_policy_and_session(self):
        self.assertEqual(self.post('/api/admin/logs',{}).status_code,401)
        value,cursor=self.binding()
        self.assertEqual(self.post('/api/admin/logs',{}).status_code,403)
        value,cursor=self.binding('app')
        self.assertEqual(self.post('/api/admin/logs',{}).status_code,403)
        value,cursor=self.binding('admin')
        value.vault.call.return_value={'data':{'policies':['terminal-analyst']}}
        self.assertEqual(self.post('/api/admin/logs',{}).status_code,401)
    def test_admin_filter_contract_and_csrf(self):
        self.binding('admin')
        for body in [{'role':'admin'},{'severity':'unsafe'},{'offset':True},{'offset':-1},{'from':'bad'},{'from':'2026-12-02','to':'2026-12-01'},{'search':'a'*121}]:
            self.assertEqual(self.post('/api/admin/logs',body).status_code,400,body)
        self.assertEqual(self.post('/api/admin/logs',{},csrf=False).status_code,403)
        self.assertEqual(self.post('/api/admin/logs',{},origin='null').status_code,403)
    def test_filters_counts_pagination_and_no_cross_account_override(self):
        self.binding('admin')
        for i in range(55):web.ledger.record('analyst','SQL success','SELECT public.orders '+str(i),'v-a',action='SelectStmt')
        web.ledger.record('app','SQL denied','restricted','v-b',sqlstate='42501')
        result=self.post('/api/admin/logs',{'account':'analyst','source':'application','severity':'Normal','kind':'sql','search':'orders'}).get_json()
        self.assertEqual(result['total'],55);self.assertEqual(len(result['events']),50);self.assertTrue(result['has_more'])
        result=self.post('/api/admin/logs',{'account':'analyst','offset':50}).get_json()
        self.assertEqual(len(result['events']),5);self.assertFalse(result['has_more'])
        self.assertEqual(self.post('/api/admin/logs',{'severity':'Critical','source':'application'}).get_json()['total'],1)
    def test_classification_uses_statement_type_not_sql_substrings(self):
        self.binding('admin')
        self.post('/api/sql',{'query':"SELECT 'DROP TABLE example'",'request_id':'a'*32})
        result=self.post('/api/admin/logs',{'source':'application'}).get_json()
        self.assertEqual(result['events'][0]['severity'],'Normal')
        self.post('/api/sql',{'query':'DROP TABLE example','request_id':'b'*32})
        result=self.post('/api/admin/logs',{'source':'application'}).get_json()
        self.assertEqual(result['events'][0]['severity'],'Critical')
    def test_syntax_errors_are_normal_and_denials_critical(self):
        self.assertEqual(web.ledger.warning('SQL sql_error',sqlstate='42P01')[0],'Normal')
        for code in ['28P01','28000','42501']:
            self.assertEqual(web.ledger.warning('',sqlstate=code)[0],'Critical')
        self.assertEqual(web.ledger.warning('',native_severity='PANIC')[0],'Critical')
    def test_admin_native_records_correlate_accounts_and_omit_passwords(self):
        self.binding('admin');web.ledger.record('analyst','connection','TLS','v-actual')
        folder=Path(_TEST_DIR.name)/'admin-pglog';folder.mkdir(exist_ok=True)
        rows=[{'timestamp':'2026-12-01 12:00:00.123+00','user':'v-actual','message':'AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.orders,SELECT id FROM public.orders,<not logged>'},
              {'timestamp':'2026-12-01T12:01:00Z','user':'unknown','error_severity':'FATAL','state_code':'28P01','message':'password authentication failed'},
              {'timestamp':'2026-12-01T12:02:00Z','user':'v-actual','message':"ALTER ROLE x PASSWORD 'PRIVATE_LITERAL'"}]
        (folder/'sample.json').write_text('\n'.join(json.dumps(row) for row in rows)+'\nbad-json\n[]',encoding='utf-8')
        with patch.object(web.ledger,'PGLOG',str(folder)):
            result=self.post('/api/admin/logs',{'source':'postgresql','from':'2026-12-01T12:00','to':'2026-12-01T12:01:30'}).get_json()
        self.assertEqual(result['total'],2);self.assertEqual(result['counts'],{'Critical':1,'Normal':1})
        self.assertEqual({e['account'] for e in result['events']},{'analyst','other'})
        self.assertNotIn('PRIVATE_LITERAL',json.dumps(result));self.assertIn('skipped',' '.join(result['notices']))
    def test_legacy_ledger_schema_upgrades_without_losing_history(self):
        import sqlite3
        path=Path(_TEST_DIR.name)/'old.sqlite'
        with sqlite3.connect(str(path)) as conn:
            conn.execute('CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,stamp REAL NOT NULL,role TEXT NOT NULL,kind TEXT NOT NULL,dbuser TEXT,detail TEXT NOT NULL)')
            conn.execute("INSERT INTO events(stamp,role,kind,detail) VALUES(1,'monitor','login accepted','Historical')")
        with patch.object(web.ledger,'DB',str(path)):
            result=web.ledger.admin_logs({'account':'monitor'})
        self.assertEqual(result['total'],1)
    def test_retire_monitor_targets_only_terminal_account_and_tokens(self):
        from provision import retire_monitor
        calls=[]
        def call(method,path,payload=None):
            calls.append((method,path,payload))
            if method=='LIST':return {'data':{'keys':['monitor-token','admin-token']}}
            if path=='auth/token/lookup-accessor':return {'data':{'policies':['terminal-monitor' if payload['accessor']=='monitor-token' else 'terminal-admin']}}
            return {}
        retire_monitor(call)
        self.assertIn(('POST','sys/leases/revoke-prefix/database/creds/monitor',{'sync':True}),calls)
        revoked=[payload['accessor'] for method,path,payload in calls if path=='auth/token/revoke-accessor']
        self.assertEqual(revoked,['monitor-token'])
        self.assertFalse(any('approle' in path for _,path,_ in calls))

    def test_same_cookie_has_independent_roles_and_logout(self):
        analyst,_=self.binding('analyst','a'*32);admin,_=self.binding('admin','b'*32)
        for tab,role in [('a'*32,'analyst'),('b'*32,'admin')]:
            result=self.client.get('/api/state',headers={'X-Terminal-Tab':tab}).get_json()
            self.assertEqual(result['role'],role)
        self.assertEqual(self.post('/api/admin/logs',{},tab='a'*32).status_code,403)
        self.assertEqual(self.post('/api/admin/logs',{},tab='b'*32).status_code,200)
        self.assertTrue(self.post('/api/sql',{'query':'\\logout','request_id':'a'*32},tab='a'*32).get_json()['logout'])
        self.assertTrue(analyst.closed);self.assertFalse(admin.closed)
        self.assertEqual(self.client.get('/api/state',headers={'X-Terminal-Tab':'b'*32}).get_json()['role'],'admin')
    def test_tab_context_is_bound_to_http_only_browser_cookie(self):
        self.binding('admin','b'*32)
        other=web.app.test_client();other.get('/')
        with other.session_transaction() as saved:csrf=saved['csrf']
        result=other.post('/api/admin/logs',json={},headers={'X-Terminal-Tab':'b'*32,'X-CSRF-Token':csrf,'Origin':'http://localhost'})
        self.assertEqual(result.status_code,401)
    def test_new_or_missing_context_never_inherits_an_account(self):
        self.binding('admin')
        self.assertFalse(self.client.get('/api/state',headers={'X-Terminal-Tab':'b'*32}).get_json()['authenticated'])
        self.assertEqual(self.post('/api/admin/logs',{},tab='b'*32).status_code,401)
        for tab in ['','admin','x'*32,'a'*400]:
            self.assertEqual(self.post('/api/admin/logs',{},tab=tab).status_code,400)

if __name__=='__main__':unittest.main(verbosity=2)
