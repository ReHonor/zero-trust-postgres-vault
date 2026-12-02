"""Native Vault Login MFA/operator helpers; no seeds are retained by the app."""
import base64,hashlib,hmac,json,re,struct,time
from urllib.parse import urlsplit,parse_qs
from provision import ROLES,data

ENFORCEMENT='terminal-login'

def entity(call,role):
    if role not in ROLES:raise RuntimeError('Choose analyst, app, admin or monitor.')
    mount=data(call('GET','sys/auth'))['userpass/']['accessor']
    found=data(call('POST','identity/lookup/entity',{'alias_name':role,'alias_mount_accessor':mount}))
    if found.get('id'):return found['id']
    created=data(call('POST','identity/entity',{'name':'terminal-'+role}))
    call('POST','identity/entity-alias',{'name':role,'mount_accessor':mount,'canonical_id':created['id']})
    return created['id']

def revoke_tokens(call,entity_id):
    entries=data(call('LIST','auth/token/accessors')).get('keys',[]);count=0
    for accessor in entries:
        info=data(call('POST','auth/token/lookup-accessor',{'accessor':accessor}))
        if info.get('entity_id')==entity_id:
            call('POST','auth/token/revoke-accessor',{'accessor':accessor});count+=1
    return count

def contain(call,role):
    target=entity(call,role)
    call('POST','identity/entity/id/'+target,{'disabled':True})
    count=revoke_tokens(call,target)
    return {'role':role,'entity_id':target,'revocations_requested':count,'disabled':True}

def enable(call,role):
    target=entity(call,role);call('POST','identity/entity/id/'+target,{'disabled':False})
    return {'role':role,'disabled':False}

def totp(secret,stamp=None):
    raw=base64.b32decode(secret.upper()+'='*((-len(secret))%8))
    counter=int((time.time() if stamp is None else stamp)//30)
    digest=hmac.new(raw,struct.pack('>Q',counter),hashlib.sha1).digest();offset=digest[-1]&15
    return str((struct.unpack('>I',digest[offset:offset+4])[0]&0x7fffffff)%1000000).zfill(6)

def seed_from_url(url):
    parsed=urlsplit(url)
    if parsed.scheme!='otpauth':raise RuntimeError('Vault did not return a TOTP enrollment URI.')
    values=parse_qs(parsed.query)
    if values.get('algorithm',['SHA1'])[0]!='SHA1' or values.get('digits',['6'])[0]!='6' or values.get('period',['30'])[0]!='30':
        raise RuntimeError('Unexpected MFA algorithm configuration.')
    return values['secret'][0]

def new_method(call):
    return data(call('POST','identity/mfa/method/totp',{'method_name':'terminal-totp','issuer':'ZT SQL Terminal',
        'period':30,'algorithm':'SHA1','digits':6,'skew':1,'max_validation_attempts':3}))['method_id']

def generate(call,method_id,entity_id):
    return data(call('POST','identity/mfa/method/totp/admin-generate',{'method_id':method_id,'entity_id':entity_id}))

def enforce(call,method_id):
    accessor=data(call('GET','sys/auth'))['userpass/']['accessor']
    call('POST','identity/mfa/login-enforcement/'+ENFORCEMENT,{'mfa_method_ids':[method_id],'auth_method_accessors':[accessor]})

def enroll_interactive(call,path,read_code,print_line=print):
    if path.exists():state=json.loads(path.read_text())
    else:
        state={'method_id':new_method(call),'enrolled':{}}
        path.write_text(json.dumps(state));path.chmod(0o600)
    method_id=state['method_id']
    for role in ROLES:
        target=entity(call,role)
        state.setdefault('entities',{})[role]=target
        if state.get('enrolled',{}).get(role):continue
        current=data(call('GET','identity/entity/id/'+target))
        if method_id in json.dumps(current.get('mfa_secrets') or {}):
            answer=input('An unfinished factor exists for '+role+'. Type RESET '+role+' to replace it: ')
            if answer!='RESET '+role:raise RuntimeError('Enrollment stopped without replacing the factor.')
            call('POST','identity/mfa/method/totp/admin-destroy',{'method_id':method_id,'entity_id':target})
        generated=generate(call,method_id,target);secret=seed_from_url(generated['url'])
        print_line('\nAdd a time-based authenticator entry named ZT SQL Terminal / '+role+'.')
        print_line('Manual setup key (shown only now): '+secret)
        print_line('Settings: 6 digits, 30 seconds, SHA1. Never send this key to an online QR service.')
        for _ in range(5):
            code=read_code('Enter the current code from the '+role+' authenticator: ')
            now=time.time()
            if re.fullmatch('[0-9]{6}',code or '') and any(hmac.compare_digest(code,totp(secret,now+shift*30)) for shift in (-1,0,1)):break
            print_line('Code did not match. Check the entry and phone time.')
        else:raise RuntimeError('Enrollment was not verified.')
        state.setdefault('enrolled',{})[role]=True
        path.write_text(json.dumps(state));path.chmod(0o600);secret='';generated={};code=''
    enforce(call,method_id)
    for target in state['entities'].values():revoke_tokens(call,target)
    state['enforced']=True;path.write_text(json.dumps(state));path.chmod(0o600)
    return method_id
