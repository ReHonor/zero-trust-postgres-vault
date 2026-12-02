"""Regression checks use controlled service doubles, never live business data."""
import json
import unittest
from unittest.mock import patch

import engine
import journey


class AuthenticationError(Exception):
    pgcode='28P01'


class FakeVault:
    def __init__(self,role):
        self.role=role
        self.token='test-token-not-a-real-secret-'+role
        self.revoked=False
        self.calls=[]
        self.granted=180
        self.renew_denied=False
    def call(self,method,path,data=None):
        self.calls.append((method,path,data))
        if path.startswith('database/creds/'):
            return {'data':{'username':'v-test-'+self.role,'password':'test-password-not-a-real-secret'},
                    'lease_duration':30,'lease_id':'database/creds/'+self.role+'/fixture','renewable':True}
        if path=='sys/leases/renew':
            if self.renew_denied:raise engine.VaultError(403)
            return {'lease_duration':self.granted,'renewable':True}
        if path=='auth/token/revoke-self':self.revoked=True;return {}
        return {}
    def revoke(self):self.call('POST','auth/token/revoke-self',{})


class FakeBroker:
    def __init__(self):self.vaults=[]
    def login(self,role):
        vault=FakeVault(role);self.vaults.append(vault);return vault


class Cursor:
    def __init__(self,connection):self.conn=connection;self.description=[];self.rows=[]
    def __enter__(self):return self
    def __exit__(self,*args):return False
    def execute(self,sql,parameters=None):
        self.conn.database.queries.append((sql,parameters))
        if sql.startswith('SELECT ssl,'):
            columns=['ssl','version','cipher'];self.rows=[(True,'TLSv1.3','fixture-cipher')]
        elif sql=='SELECT current_user':
            columns=['current_user'];self.rows=[(self.conn.user,)]
        elif sql==journey.ORDERS_SQL:
            columns=['id','customer','city','product','amount_mad','created_at'];self.rows=[(1,'Fake customer','Fes','Seed order','100.00','2026-11-27')]
        elif sql==journey.CUSTOMERS_SQL:
            columns=['id','full_name','city'];self.rows=[(1,'Fake customer','Fes')]
        elif sql==journey.REPORT_SQL:
            columns=['city','order_count','total_mad'];self.rows=[('Fes',1,'100.00')]
        elif sql==journey.INSERT_SQL:
            columns=['id','product','amount_mad'];self.rows=[(10,parameters[1],str(parameters[2]))]
        elif sql==journey.UPDATE_SQL:
            columns=['id','product','amount_mad'];self.rows=[(parameters[2],parameters[0],str(parameters[1]))]
        else:columns=[];self.rows=[]
        self.description=[(name,) for name in columns]
        self.rowcount=len(self.rows)
        self.statusmessage='SELECT' if columns else 'OK'
    def fetchone(self):return self.rows[0] if self.rows else None
    def fetchmany(self,n):return self.rows[:n]


class Connection:
    def __init__(self,database,user):self.database=database;self.user=user;self.autocommit=True
    def cursor(self):return Cursor(self)
    def commit(self):
        if self.database.commit_error:raise OSError('Unconfirmed commit')
        self.database.commits+=1
    def rollback(self):self.database.rollbacks+=1
    def close(self):self.database.closed+=1


class Database:
    def __init__(self,broker):
        self.broker=broker;self.queries=[];self.commits=0;self.rollbacks=0;self.closed=0
        self.offline=False;self.commit_error=False
    def connect(self,**kwargs):
        if self.offline:raise OSError('Network unavailable')
        matches=[v for v in self.broker.vaults if 'v-test-'+v.role==kwargs['user']]
        if matches and matches[-1].revoked:raise AuthenticationError('password authentication failed')
        return Connection(self,kwargs['user'])


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.now=[1000.0]
        self.broker=FakeBroker();self.database=Database(self.broker)
        self.service=journey.JourneyService(self.broker,lambda:self.now[0])
        self.connect=patch.object(engine,'connect_db',side_effect=self.database.connect)
        self.connect.start();self.addCleanup(self.connect.stop)
    def work(self,role='analyst',seconds=180):
        response=self.service.login('a'*64,role)
        work=self.service.get(response['id'],'a'*64)
        work.provision(seconds)
        return work
    def order(self,**changes):
        data={'request_id':'1'*32,'product':'Headset','amount':'99.90','customer_id':'1'}
        data.update(changes);return data
    def assert_error(self,status,callback):
        with self.assertRaises(journey.JourneyError) as error:callback()
        self.assertEqual(error.exception.status,status)
    def test_only_two_roles(self):
        self.assert_error(400,lambda:self.service.login('a'*64,'admin'))
        self.assertFalse(self.broker.vaults)
    def test_real_identity_fields_are_redacted(self):
        public=self.work().public();serialized=json.dumps(public)
        self.assertNotIn('test-token-not-a-real-secret',serialized)
        self.assertNotIn('test-password-not-a-real-secret',serialized)
        self.assertTrue(public['username'] and public['token_fingerprint'])
    def test_original_lease_option(self):
        work=self.work(seconds=30)
        self.assertEqual(work.public()['remaining'],30)
        self.assertEqual(len(work.actor.vault.calls),1)
    def test_actual_renewal_duration_is_used(self):
        data=self.service.login('a'*64,'app');work=self.service.get(data['id'],'a'*64)
        work.actor.vault.granted=120;work.provision(180)
        self.assertEqual(work.public()['remaining'],120)
        self.assertEqual(work.initial_lease,30)
    def test_denied_renewal_keeps_original_duration(self):
        data=self.service.login('a'*64,'app');work=self.service.get(data['id'],'a'*64)
        work.actor.vault.renew_denied=True;work.provision(180)
        self.assertEqual(work.granted_lease,30)
        self.assertEqual(work.renewal,'not_permitted')
    def test_retry_does_not_mint_new_credentials(self):
        work=self.work();work.provision(180)
        self.assertEqual(sum(path.startswith('database/creds/') for _,path,_ in work.actor.vault.calls),1)
    def test_analyst_reads_safe_columns_and_report(self):
        work=self.work();result=work.load_work(report=True)
        self.assertEqual(result['tables']['report']['columns'],['city','order_count','total_mad'])
        self.assertTrue(result['tls']['verified'])
        self.assertFalse(any('national_id' in sql for sql,_ in self.database.queries))
    def test_analyst_cannot_save_orders(self):
        work=self.work();self.assert_error(403,lambda:work.save_order(self.order()))
        self.assertEqual(self.database.commits,0)
    def test_manager_creates_committed_order(self):
        work=self.work('app');work.load_work();work.save_order(self.order())
        self.assertEqual(self.database.commits,1)
        self.assertEqual(work.created_ids,[10])
    def test_sql_values_remain_bound_parameters(self):
        work=self.work('app');work.load_work()
        name="Headset'); DROP TABLE orders; --"
        work.save_order(self.order(product=name))
        sql,parameters=next(q for q in self.database.queries if q[0]==journey.INSERT_SQL)
        self.assertNotIn(name,sql)
        self.assertIn(name,parameters[1])
    def test_duplicate_submission_does_not_repeat_insert(self):
        work=self.work('app');work.load_work();work.save_order(self.order());work.save_order(self.order())
        self.assertEqual(self.database.commits,1)
    def test_nonce_reuse_with_changed_payload_is_rejected(self):
        work=self.work('app');work.load_work();work.save_order(self.order())
        self.assert_error(409,lambda:work.save_order(self.order(amount='88.00')))
    def test_uncertain_commit_is_not_repeated(self):
        work=self.work('app');work.load_work();self.database.commit_error=True
        with self.assertRaises(OSError):work.save_order(self.order())
        self.assert_error(409,lambda:work.save_order(self.order()))
        self.assertEqual(sum(sql==journey.INSERT_SQL for sql,_ in self.database.queries),1)
    def test_manager_cannot_edit_seed_rows_through_form(self):
        work=self.work('app');work.load_work()
        self.assert_error(403,lambda:work.save_order({'request_id':'2'*32,'product':'Revised','amount':'50','order_id':'1'},True))
    def test_manager_edits_created_order(self):
        work=self.work('app');work.load_work();work.save_order(self.order())
        work.save_order({'request_id':'2'*32,'product':'Revised','amount':'50','order_id':'10'},True)
        self.assertEqual(self.database.commits,2)
    def test_price_bounds_and_nonfinite_values(self):
        for price in ['NaN','Infinity','-1','0','100001','1.001','1e3']:
            self.assert_error(400,lambda:journey.amount(price))
    def test_owner_isolation(self):
        work=self.work();self.assert_error(404,lambda:self.service.get(work.id,'b'*64))
    def test_one_live_identity_per_person_and_browser(self):
        self.work();self.service.login('a'*64,'app')
        self.assert_error(409,lambda:self.service.login('a'*64,'analyst'))
    def test_fresh_connection_before_revoke_and_cached_reconnect(self):
        work=self.work();work.load_work();work.revoke();result=work.reconnect_old()
        self.assertEqual(result['reconnect']['outcome'],'blocked')
        self.assertTrue(work.revoke_verified_at)
        self.assertEqual(sum(path.startswith('database/creds/') for _,path,_ in work.actor.vault.calls),1)
    def test_revoke_not_claimed_if_positive_control_fails(self):
        work=self.work();self.database.offline=True
        with self.assertRaises(OSError):work.revoke()
        self.assertFalse(work.actor.vault.revoked)
    def test_reconnect_network_failure_is_not_auth_denial(self):
        work=self.work();work.revoke();self.database.offline=True
        self.assertEqual(work.reconnect_old()['reconnect']['outcome'],'error')
    def test_natural_expiry_is_not_manual_revocation(self):
        work=self.work();self.now[0]+=181
        self.assertEqual(work.public()['state'],'expired')
        self.assert_error(409,work.revoke)
        self.assert_error(409,work.reconnect_old)
    def test_expired_token_does_not_trap_browser_on_switch_profile(self):
        work=self.work();self.now[0]+=181
        with patch.object(work.actor.vault,'revoke',side_effect=engine.VaultError(403)):
            work.close()
        self.assertEqual(work.state,'closed')
        self.assertFalse(work.actor.revoked)
    def test_reaper_revokes_only_owned_token_then_removes_old_state(self):
        work=self.work();self.now[0]+=301;self.service.reap()
        self.assertTrue(work.actor.vault.revoked)
        self.now[0]+=300;self.service.reap()
        self.assertNotIn(work.id,self.service.sessions)
    def test_audit_matches_username_and_never_uses_statement_field(self):
        work=self.work()
        rows=[{'user':'v-test-analyst','timestamp':'2026-11-27 12:00:00 UTC','message':'AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.orders,SELECT id FROM orders,<not logged>','statement':'must-not-be-displayed'},
              {'user':'someone-else','message':'AUDIT: SESSION,1,1,READ,SELECT,TABLE,secret,other,<not logged>'}]
        with patch.object(engine,'log_records',return_value=rows):evidence=work.evidence()
        self.assertEqual(len(evidence['audit']),1)
        self.assertNotIn('must-not-be-displayed',json.dumps(evidence))


class EditorTests(unittest.TestCase):
    setUp=WorkflowTests.setUp
    work=WorkflowTests.work
    assert_error=WorkflowTests.assert_error
    def data(self,query='SELECT 1',mode='preview',nonce='e'*32):
        return dict(query=query,mode=mode,request_id=nonce)
    def test_editor_commit_and_duplicate_receipt(self):
        work=self.work('app');data=self.data(mode='commit')
        self.assertEqual(work.execute_sql(data)['last_query']['transaction'],'committed')
        work.execute_sql(data);self.assertEqual(self.database.commits,1)
        self.assert_error(409,lambda:work.execute_sql(self.data('SELECT 2',mode='commit')))
    def test_editor_preview_rolls_back(self):
        work=self.work();self.assertEqual(work.execute_sql(self.data())['last_query']['transaction'],'rolled_back')
        self.assertEqual(self.database.commits,0)
    def test_editor_statement_parser(self):
        work=self.work()
        for query in ['SELECT 1; SELECT 2','BEGIN','COMMIT','ROLLBACK','DO $$BEGIN NULL; END$$','CALL something()','nonsense broken sql']:
            self.assert_error(400,lambda:work.execute_sql(self.data(query)))
        result=work.execute_sql(self.data("SELECT ';'; -- comment"))
        self.assertEqual(result['last_query']['status'],'success')
    def test_editor_no_network_failure_as_denial(self):
        work=self.work();self.database.offline=True
        self.assertEqual(work.execute_sql(self.data())['last_query']['status'],'connection_error')
    def test_editor_unconfirmed_commit_not_repeated(self):
        work=self.work();self.database.commit_error=True
        self.assertEqual(work.execute_sql(self.data(mode='commit'))['last_query']['status'],'unconfirmed')
        self.assert_error(409,lambda:work.execute_sql(self.data(mode='commit')))
    def test_editor_requires_unexpired_account(self):
        work=self.work();self.now[0]+=181
        self.assert_error(409,lambda:work.execute_sql(self.data()))
    def test_secret_only_explicit_reveal(self):
        work=self.work()
        self.assertEqual(work.reveal('vault_token')['value'],work.actor.vault.token)
        self.assertEqual(work.reveal('db_password')['value'],work.actor.secret['data']['password'])
        self.assert_error(400,lambda:work.reveal('broker_token'))
        raw=work.actor.vault.token
        work.execute_sql(self.data("SELECT '"+raw+"'"))
        self.assertNotIn(raw,json.dumps(work.public()))


class IncidentTests(unittest.TestCase):
    work=WorkflowTests.work
    assert_error=WorkflowTests.assert_error
    def setUp(self):
        WorkflowTests.setUp(self)
        original=Cursor.execute
        def execute(cursor,sql,parameters=None):
            if cursor.conn.user.endswith('analyst') and ('national_id' in sql or sql.startswith('UPDATE orders')):
                error=Exception('permission denied');error.pgcode='42501';raise error
            original(cursor,sql,parameters)
        mocked=patch.object(Cursor,'execute',execute);mocked.start();self.addCleanup(mocked.stop)
    def test_incident_actual_denials_and_same_snapshot(self):
        work=self.work();work.incident_action('legitimate');work.incident_action('capture')
        password=work.stolen['password']
        work.actor.secret['data']['password']='changed-only-in-fixture'
        for stage in ['stolen-read','protected','tamper']:
            state=work.incident_action(stage)
            self.assertTrue(state['incident'][stage]['matched'])
            self.assertEqual(engine.connect_db.call_args.kwargs['password'],password)
        self.assertNotIn(password,json.dumps(state))
    def test_capture_requires_active_account_and_positive_control(self):
        work=self.work();self.database.offline=True
        self.assert_error(409,lambda:work.incident_action('capture'))
        self.assertIsNone(work.stolen)
    def test_attack_requires_capture(self):
        work=self.work()
        self.assert_error(409,lambda:work.incident_action('protected'))
    def test_only_manager_can_be_authorized_comparison(self):
        analyst=self.work();self.assert_error(400,lambda:analyst.incident_action('role-control'))
        manager=self.work('app')
        self.assertTrue(manager.incident_action('role-control')['incident']['role-control']['matched'])
        self.assertEqual(self.database.commits,0)
    def test_containment_is_actual_captured_login_refusal(self):
        work=self.work();work.incident_action('capture')
        self.assert_error(409,lambda:work.incident_action('retry-stolen'))
        work.incident_action('contain')
        state=work.incident_action('retry-stolen')
        self.assertTrue(state['incident']['retry-stolen']['matched'])
        self.assertEqual(state['incident']['retry-stolen']['outcome'],'refused')
    def test_network_failure_is_not_containment_proof(self):
        work=self.work();work.incident_action('capture');work.incident_action('contain')
        self.database.offline=True
        proof=work.incident_action('retry-stolen')['incident']['retry-stolen']
        self.assertFalse(proof['matched']);self.assertEqual(proof['outcome'],'inconclusive')
    def test_expiry_requires_wait_and_never_manual_revoke(self):
        work=self.work(seconds=30);work.incident_action('expiry-baseline')
        self.assert_error(409,lambda:work.incident_action('expiry-check'))
        self.now[0]+=32
        with patch.object(engine,'connect_db',side_effect=AuthenticationError('password authentication failed')):
            proof=work.incident_action('expiry-check')['incident']['expiry-check']
        self.assertTrue(proof['matched']);self.assertFalse(work.actor.revoked)
    def test_expired_capture_is_not_manual_containment(self):
        work=self.work(seconds=30);work.incident_action('capture');self.now[0]+=32
        self.assert_error(409,lambda:work.incident_action('contain'))
        self.assertFalse(work.actor.revoked)

    def test_cleanup_revocation_is_not_natural_expiry_proof(self):
        work=self.work(seconds=30);work.incident_action('expiry-baseline')
        self.now[0]+=301;self.service.reap()
        self.assert_error(409,lambda:work.incident_action('expiry-check'))
    def test_revoked_access_countdown_is_zero(self):
        work=self.work();work.incident_action('capture');work.incident_action('contain')
        self.assertEqual(work.public()['remaining'],0)


if __name__=='__main__':unittest.main(verbosity=2)
