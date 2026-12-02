"""Internal business-journey API. Dashboard authentication remains the public gateway."""
import hmac
import os
import re
import threading
import time

from flask import Flask, jsonify, request
import engine
from journey import JourneyError, JourneyService

app=Flask(__name__)
app.config['MAX_CONTENT_LENGTH']=65536
API_KEY=os.getenv('DEMO_API_KEY','')
broker=engine.Broker(os.getenv('DEMO_BROKER_TOKEN',''))
service=JourneyService(broker)


@app.before_request
def authenticate():
    if request.path=='/healthz':return None
    supplied=request.headers.get('Authorization','')
    if not API_KEY or not hmac.compare_digest(supplied.encode(),('Bearer '+API_KEY).encode()):
        return jsonify(error='Authentication required'),401
    if request.path.startswith('/v2/sessions') and not re.fullmatch('[0-9a-f]{64}',request.headers.get('X-Journey-Owner','')):
        return jsonify(error='Browser-session binding required'),400


def ready():
    if not API_KEY or not broker.vault.token:return False
    try:
        with broker.lock:broker.vault.call('GET','auth/token/lookup-self')
        return True
    except Exception:return False


@app.get('/healthz')
def health():
    return ('ok',200) if ready() else ('Demo broker unavailable',503)


@app.get('/v2/health')
def capabilities():
    return (jsonify(version='personal-command-centres-v2',roles=['analyst','app']),200) if ready() else (jsonify(error='Run scripts/run-demo.sh to configure the broker.'),503)


def payload(keys):
    data=request.get_json(silent=True)
    if not isinstance(data,dict) or set(data)!=set(keys):
        raise JourneyError(400,'Unexpected request fields.')
    return data


def work_session(session_id):
    if not re.fullmatch('[0-9a-f]{32}',session_id):raise JourneyError(404,'Work session not found.')
    return service.get(session_id,request.headers.get('X-Journey-Owner',''))


@app.post('/v2/sessions')
def login():
    data=payload(['role'])
    if not isinstance(data['role'],str):raise JourneyError(400,'Invalid profile.')
    return jsonify(service.login(request.headers['X-Journey-Owner'],data['role'])),201


@app.get('/v2/sessions/<session_id>')
def describe(session_id):
    work=work_session(session_id)
    with work.lock:return jsonify(work.public())


@app.get('/v2/sessions/<session_id>/evidence')
def evidence(session_id):
    work=work_session(session_id)
    with work.lock:return jsonify(work.scrub(work.evidence()))


@app.post('/v2/sessions/<session_id>/<action>')
def operate(session_id,action):
    work=work_session(session_id)
    with work.lock:
        if action=='incident':
            data=payload(['stage'])
            if not isinstance(data['stage'],str):raise JourneyError(400,'Choose an incident stage.')
            return jsonify(work.incident_action(data['stage']))
        elif action=='reveal':
            data=payload(['field'])
            return jsonify(work.reveal(data['field']))
        elif action=='sql':
            return jsonify(work.execute_sql(payload(['query','mode','request_id'])))
        elif action=='connect':
            payload([])
            work.sql([('SELECT current_user',None)])
            work.event('SQL connection verified','SELECT current_user','A fresh connection used this temporary account and verified TLS.')
            result=work.public()
        elif action=='credentials':
            data=payload(['seconds'])
            if type(data['seconds']) is not int or data['seconds'] not in (30,180):
                raise JourneyError(400,'Choose the original lease or the bounded presentation renewal.')
            result=work.provision(data['seconds'])
        elif action in ('workspace','report','monitor','revoke','reconnect','close'):
            payload([])
            if action=='workspace':result=work.load_work()
            elif action=='report':result=work.load_work(report=True)
            elif action=='monitor':result=work.monitor_report()
            elif action=='revoke':result=work.revoke()
            elif action=='reconnect':result=work.reconnect_old()
            else:
                work.close()
                result=work.public()
        elif action in ('create-order','update-order'):
            data=payload(['request_id','product','amount','order_id' if action=='update-order' else 'customer_id'])
            result=work.save_order(data,update=action=='update-order')
        else:raise JourneyError(404,'Unknown workflow action.')
        return jsonify(result)


@app.errorhandler(JourneyError)
def workflow_error(error):return jsonify(error=error.message),error.status


@app.errorhandler(engine.VaultError)
def vault_error(error):
    return jsonify(error='Vault could not complete this operation (HTTP %s). Check the runner configuration.' % error.status),503


@app.errorhandler(Exception)
def service_error(error):
    from werkzeug.exceptions import HTTPException
    if isinstance(error,HTTPException):return jsonify(error=error.name),error.code
    app.logger.warning('Journey operation failed: %s',type(error).__name__)
    return jsonify(error='The operation could not be confirmed. Inspect the current workspace before repeating a save.'),503


def maintenance():
    next_renew=time.monotonic()+20*60
    while True:
        time.sleep(10)
        try:service.reap()
        except Exception:app.logger.warning('Session cleanup did not complete')
        if time.monotonic()>=next_renew:
            try:
                with broker.lock:broker.vault.call('POST','auth/token/renew-self',{})
            except Exception:app.logger.warning('Broker renewal failed; rerun scripts/run-demo.sh')
            next_renew=time.monotonic()+20*60


threading.Thread(target=maintenance,daemon=True).start()
