"""Two business workspaces, behind the existing dashboard login and CSRF protection."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import uuid
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from flask import Blueprint, Response, abort, jsonify, redirect, render_template_string, request, session, url_for

demo_bp=Blueprint('demo',__name__,url_prefix='/demo')
HERE=Path(__file__).parent
PAGE=(HERE/'journey.html').read_text(encoding='utf-8')
STYLE=(HERE/'journey.css').read_text(encoding='utf-8')
SCRIPT=(HERE/'journey.js').read_text(encoding='utf-8')
API_KEY=os.getenv('DEMO_API_KEY','')
RUNNER=os.getenv('DEMO_RUNNER_URL','http://demo-runner:8081').rstrip('/')
PROFILES={
 'analyst':{'title':'Sales analyst','persona':'Meryem','initials':'MY','group':'analyst_ro',
            'description':'Understand sales performance and prepare a regional report.',
            'permissions':'SELECT on orders; SELECT on customers(id, full_name, city). No INSERT, UPDATE or DELETE.'},
 'app':{'title':'Order manager','persona':'Bilal','initials':'BL','group':'app_rw',
        'description':'Record a customer order and correct its product or amount.',
        'permissions':'SELECT, INSERT and UPDATE on customers and orders, plus sequence access. No DELETE or table ownership.'},
}


@demo_bp.record_once
def configure(state):
    if not state.app.secret_key:
        key=API_KEY.encode() if API_KEY else secrets.token_bytes(32)
        state.app.secret_key=hmac.new(key,b'demo-session-key',hashlib.sha256).digest()
    state.app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',
                            SESSION_COOKIE_NAME='zt_demo_session',SESSION_COOKIE_PATH='/demo')
    state.app.config['MAX_CONTENT_LENGTH']=65536


def csrf():
    if 'journey_csrf' not in session:session['journey_csrf']=secrets.token_urlsafe(32)
    return session['journey_csrf']


def owner():
    if 'journey_owner' not in session:session['journey_owner']=secrets.token_hex(32)
    return session['journey_owner']


@demo_bp.before_request
def protect_forms():
    if request.method!='POST':return None
    origin=request.headers.get('Origin')
    if origin and origin!=request.host_url.rstrip('/'):
        abort(403,'Cross-origin submissions are not accepted.')
    supplied=request.form.get('csrf','')
    expected=session.get('journey_csrf','')
    if not expected or not hmac.compare_digest(supplied.encode(),expected.encode()):
        abort(403,'Refresh the business demo before submitting this form.')


class GatewayError(Exception):
    def __init__(self,status,message):self.status,self.message=status,message


def api(method,path,data=None):
    if not API_KEY:raise GatewayError(503,'Run scripts/run-demo.sh and scripts/run-dashboard.sh to configure the business demo.')
    body=None if data is None else json.dumps(data).encode()
    req=Request(RUNNER+path,data=body,method=method,
                headers={'Authorization':'Bearer '+API_KEY,'Content-Type':'application/json','X-Journey-Owner':owner()})
    try:
        with urlopen(req,timeout=35) as response:raw=response.read(2000000)
        return json.loads(raw)
    except HTTPError as error:
        try:message=json.loads(error.read(8000)).get('error','The demo service could not complete the operation.')
        except Exception:message='The demo service could not complete the operation.'
        raise GatewayError(error.code,str(message)) from None
    except (URLError,TimeoutError,OSError,ValueError):
        raise GatewayError(503,'The demo service could not be reached. A save may be unconfirmed; inspect the order list before resubmitting.') from None


def identity_path():
    work_id=session.get('journey_id','')
    if not isinstance(work_id,str) or not re.fullmatch('[0-9a-f]{32}',work_id):
        raise GatewayError(404,'Choose a business profile to begin.')
    return '/v2/sessions/'+work_id


def notice(message,level='info'):session['journey_notice']={'message':message,'level':level}


@demo_bp.get('/assets/journey.js')
def javascript():return Response(SCRIPT,mimetype='text/javascript',headers={'Cache-Control':'no-store'})



EXAMPLES={
 'orders':('Recent orders','SELECT id, product, amount_mad FROM orders ORDER BY id DESC LIMIT 5;'),
 'customers':('Customer directory','SELECT id, full_name, city FROM customers LIMIT 5;'),
 'report':('Sales by city',"SELECT c.city, count(o.id) AS orders, sum(o.amount_mad) AS sales_mad\nFROM customers c JOIN orders o ON o.customer_id=c.id\nGROUP BY c.city ORDER BY sales_mad DESC;"),
 'insert':('Create an order',"INSERT INTO orders(customer_id, product, amount_mad)\nVALUES (1, 'Command centre headset', 499.00)\nRETURNING id, product, amount_mad;"),
 'update':('Update an order',"UPDATE orders SET amount_mad=449.00\nWHERE id=0 -- Replace 0 with the order ID you created\nRETURNING id, product, amount_mad;"),
 'identity':('Current identity','SELECT current_user, current_database();'),
}


def valid_role(role):
    if role not in PROFILES:abort(404)
    return role


def ids():
    mapping=session.get('command_ids',{})
    return dict(mapping) if isinstance(mapping,dict) else {}


def remember(role,value):
    mapping=ids()
    if value:mapping[role]=value
    else:mapping.pop(role,None)
    session['command_ids']=mapping


def path_for(role):
    identifier=ids().get(role,'')
    if not isinstance(identifier,str) or not re.fullmatch('[0-9a-f]{32}',identifier):
        raise GatewayError(409,'Authenticate this person with AppRole first.')
    return '/v2/sessions/'+identifier


def current(role):
    if role not in ids():return None
    try:
        value=api('GET',path_for(role))
        if value.get('role')!=role:raise GatewayError(404,'Profile mismatch.')
        return value
    except GatewayError as error:
        if error.status==404:remember(role,None);return None
        raise


def json_action():return request.accept_mimetypes.best=='application/json'


@demo_bp.get('/centres')
def catalog():
    return render_template_string(PAGE,role=None,work=None,profiles=PROFILES,style=STYLE,csrf=csrf(),notice=None)


@demo_bp.get('/people/<role>')
def person(role):
    valid_role(role)
    work=None;error=None
    try:work=current(role)
    except GatewayError as exc:error=exc.message
    examples=[EXAMPLES[key] for key in ('orders','customers','report','identity') if key in EXAMPLES]
    if role=='app':examples=[EXAMPLES[key] for key in ('orders','insert','update','identity')]
    return render_template_string(PAGE,role=role,profile=PROFILES[role],profiles=PROFILES,work=work,style=STYLE,
                                  csrf=csrf(),nonce=uuid.uuid4().hex,examples=examples,
                                  notice=session.pop('command_notice',None) or ({'level':'error','message':error} if error else None))


@demo_bp.get('/people/<role>/state')
def person_state(role):
    valid_role(role)
    try:return jsonify(work=current(role))
    except GatewayError as error:return jsonify(error=error.message),error.status


@demo_bp.get('/people/<role>/audit')
def person_audit(role):
    valid_role(role)
    try:return jsonify(api('GET',path_for(role)+'/evidence'))
    except GatewayError as error:return jsonify(error=error.message),error.status


@demo_bp.post('/people/<role>/secret')
def reveal_secret(role):
    valid_role(role)
    try:
        value=api('POST',path_for(role)+'/reveal',{'field':request.form.get('field','')})
        return jsonify(value)
    except GatewayError as error:return jsonify(error=error.message),error.status


@demo_bp.post('/people/<role>/sql')
def run_sql(role):
    valid_role(role)
    data={key:request.form.get(key,'') for key in ('query','mode','request_id')}
    try:
        result=api('POST',path_for(role)+'/sql',data)
        if json_action():return jsonify(work=result,next_request_id=uuid.uuid4().hex)
    except GatewayError as error:
        if json_action():return jsonify(error=error.message,next_request_id=uuid.uuid4().hex),error.status
        session['command_notice']={'level':'error','message':error.message}
    return redirect(url_for('demo.person',role=role)+'#sql',code=303)


@demo_bp.post('/people/<role>/<action>')
def person_action(role,action):
    valid_role(role)
    if action not in ('login','credentials','connect','monitor','revoke','reconnect','new'):abort(404)
    try:
        if action=='login':
            result=current(role)
            if not result or result['state'] not in ('authenticated','active'):
                if result:
                    api('POST',path_for(role)+'/close',{})
                result=api('POST','/v2/sessions',{'role':role})
                remember(role,result['id'])
        elif action=='new':
            if role in ids():
                try:api('POST',path_for(role)+'/close',{})
                except GatewayError as error:
                    if error.status!=404:raise
            remember(role,None);result=None
        else:
            payload={}
            endpoint=action
            if action=='credentials':
                seconds=request.form.get('seconds','180')
                if seconds not in ('30','180'):abort(400)
                payload={'seconds':int(seconds)}
            elif action=='connect':endpoint='connect'
            result=api('POST',path_for(role)+'/'+endpoint,payload)
        if json_action():return jsonify(work=result)
    except GatewayError as error:
        if json_action():return jsonify(error=error.message),error.status
        session['command_notice']={'level':'error','message':error.message}
    return redirect(url_for('demo.person',role=role),code=303)


@demo_bp.get('/workspace')
def workspace():
    return redirect(url_for('demo.catalog'))


INCIDENT_PAGE=(HERE/'incident.html').read_text(encoding='utf-8')
INCIDENT_STYLE=(HERE/'incident.css').read_text(encoding='utf-8')
INCIDENT_SCRIPT=(HERE/'incident.js').read_text(encoding='utf-8')


def case_work(role):
    return current(role)


def expiry_path():
    identifier=session.get('expiry_id','')
    if not isinstance(identifier,str) or not re.fullmatch('[0-9a-f]{32}',identifier):
        raise GatewayError(409,'Start the separate expiry demonstration first.')
    return '/v2/sessions/'+identifier


@demo_bp.get('/')
def incident_page():
    people={};expiry=None;error=None
    try:
        for role in PROFILES:people[role]=case_work(role)
        if session.get('expiry_id'):expiry=api('GET',expiry_path())
    except GatewayError as exc:error=exc.message
    return render_template_string(INCIDENT_PAGE,people=people,expiry=expiry,style=INCIDENT_STYLE,
                                  csrf=csrf(),notice=session.pop('incident_notice',None) or error)


@demo_bp.get('/assets/incident.js')
def incident_script():return Response(INCIDENT_SCRIPT,mimetype='text/javascript',headers={'Cache-Control':'no-store'})


@demo_bp.get('/incident/evidence')
def incident_evidence():
    result={}
    for role in PROFILES:
        try:result[role]=api('GET',path_for(role)+'/evidence')
        except GatewayError as error:result[role]={'error':error.message}
    return jsonify(result)


@demo_bp.get('/incident/state')
def incident_state():
    try:
        people={role:case_work(role) for role in PROFILES}
        expiry=api('GET',expiry_path()) if session.get('expiry_id') else None
        return jsonify(people=people,expiry=expiry)
    except GatewayError as error:return jsonify(error=error.message),error.status


@demo_bp.post('/incident/<stage>')
def incident_stage(stage):
    try:
        if stage=='begin':
            session.pop('incident_manager_id',None)
            if session.get('expiry_id'):
                try:api('POST',expiry_path()+'/close',{})
                except GatewayError as error:
                    if error.status!=404:raise
                session.pop('expiry_id',None)
            for role in PROFILES:
                existing=case_work(role)
                if existing:api('POST',path_for(role)+'/close',{})
                remember(role,None)
            result=api('POST','/v2/sessions',{'role':'analyst'});remember('analyst',result['id'])
            api('POST',path_for('analyst')+'/credentials',{'seconds':180})
            api('POST',path_for('analyst')+'/incident',{'stage':'legitimate'})
        elif stage=='role-control':
            existing=case_work('app')
            if existing and existing['state'] not in ('authenticated','active'):
                api('POST',path_for('app')+'/close',{});remember('app',None);existing=None
            if not existing:
                result=api('POST','/v2/sessions',{'role':'app'});remember('app',result['id'])
            api('POST',path_for('app')+'/credentials',{'seconds':180})
            api('POST',path_for('app')+'/incident',{'stage':'role-control'})
        elif stage=='monitor':api('POST',path_for('analyst')+'/monitor',{})
        elif stage=='manager-check':
            analyst=case_work('analyst')
            if not analyst or analyst['state']!='revoked' or not analyst.get('incident',{}).get('contain',{}).get('matched'):
                raise GatewayError(409,'Complete deliberate containment before checking manager isolation.')
            if ids().get('app')!=session.get('incident_manager_id') or not session.get('incident_manager_id'):
                raise GatewayError(409,'This is not the manager identity established before containment. Start fresh to prove isolation.')
            api('POST',path_for('app')+'/incident',{'stage':'manager-check'})
        elif stage=='expiry-start':
            analyst=case_work('analyst')
            if analyst and analyst['state'] in ('active','authenticated'):
                raise GatewayError(409,'Finish containment first so the separate expiry test does not replace an active analyst identity.')
            if session.get('expiry_id'):
                try:api('POST',expiry_path()+'/close',{})
                except GatewayError as error:
                    if error.status!=404:raise
            result=api('POST','/v2/sessions',{'role':'analyst'});session['expiry_id']=result['id']
            api('POST',expiry_path()+'/credentials',{'seconds':30})
            api('POST',expiry_path()+'/incident',{'stage':'expiry-baseline'})
        elif stage=='expiry-check':api('POST',expiry_path()+'/incident',{'stage':stage})
        elif stage in ('capture','stolen-read','protected','tamper','contain','retry-stolen'):
            if stage=='contain':
                manager=case_work('app')
                if not manager or manager['state']!='active' or not manager.get('incident',{}).get('role-control',{}).get('matched'):
                    raise GatewayError(409,'Run the manager comparison first to establish the independent positive control.')
                session['incident_manager_id']=ids().get('app')
            api('POST',path_for('analyst')+'/incident',{'stage':stage})
        else:abort(404)
    except GatewayError as error:session['incident_notice']=error.message
    anchor={'begin':'legitimate','capture':'compromise','stolen-read':'stolen-read','protected':'protected','tamper':'tamper','role-control':'comparison','monitor':'investigation','contain':'containment','retry-stolen':'containment','manager-check':'containment','expiry-start':'expiry','expiry-check':'expiry'}.get(stage,'')
    return redirect(url_for('demo.incident_page')+('#'+anchor if anchor else ''),code=303)
