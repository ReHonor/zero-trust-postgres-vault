#!/usr/bin/env python3

"""Interactive Ubuntu operator setup. Secrets use stdin, not argv or project files."""

import getpass,json,os,secrets,subprocess,sys,tempfile,time

from pathlib import Path

from provision import configure,retire_monitor,ROLES

PROJECT=Path(__file__).resolve().parent.parent

os.chdir(str(PROJECT));PRIVATE=PROJECT/'.terminal'

DC=['docker','compose','-f','docker-compose.yml','-f','terminal/compose.yml']



def run(args,input=None,allowed=(0,)):

    result=subprocess.run(args,input=input,text=True,capture_output=True)

    if result.returncode not in allowed:raise RuntimeError('Command failed: '+args[0]+' '+(' '.join(args[1:4]))+'. Inspect the relevant container logs; secrets were not printed.')

    return result



def dc(args,**kwargs):return run(DC+args,**kwargs)



def cli(args,token='',payload=None,allowed=(0,),missing=False):

    # The first line is read by sh; Vault reads any JSON after it directly from stdin.

    text=token+'\n'+(json.dumps(payload) if payload is not None else '')

    result=dc(['exec','-T','terminal-vault','sh','-c','IFS= read -r VAULT_TOKEN; export VAULT_TOKEN; exec vault "$@"','vault']+args,input=text,allowed=(0,2) if missing else allowed)

    if missing and result.returncode==2:

        if '404' not in result.stderr and 'No value found' not in result.stderr and 'invalid accessor' not in result.stderr.lower():raise RuntimeError('Vault lookup failed; no identity was changed.')

        return {}

    try:return json.loads(result.stdout)

    except ValueError:return {}



def root_call(token):

    def call(method,path,payload=None):

        if method=='GET':return cli(['read','-format=json',path],token)

        if method=='LIST':
            listed=cli(['list','-format=json',path],token)
            return {'data':{'keys':listed}} if isinstance(listed,list) else listed

        if method=='DELETE':return cli(['delete','-format=json',path],token)

        return cli(['write','-format=json',path,'-'],token,payload or {},missing=path in ('identity/lookup/entity','auth/token/lookup-accessor'))

    return call



def certificates():

    if (PRIVATE/'vault-ca.crt').is_file():return

    source=PRIVATE/'cert-source';source.mkdir(mode=0o700,exist_ok=True)

    with tempfile.TemporaryDirectory(prefix='ca-',dir=str(PRIVATE)) as temporary:

        temp=Path(temporary)

        run(['openssl','req','-x509','-newkey','rsa:3072','-nodes','-sha256','-days','1095','-subj','/CN=Terminal Vault private CA','-keyout',str(temp/'ca.key'),'-out',str(source/'ca.crt')])

        run(['openssl','req','-newkey','rsa:3072','-nodes','-sha256','-subj','/CN=terminal-vault','-keyout',str(source/'server.key'),'-out',str(temp/'server.csr')])

        (temp/'extensions').write_text('subjectAltName=DNS:terminal-vault,DNS:localhost,IP:127.0.0.1\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n')

        run(['openssl','x509','-req','-in',str(temp/'server.csr'),'-CA',str(source/'ca.crt'),'-CAkey',str(temp/'ca.key'),'-CAcreateserial','-days','365','-sha256','-extfile',str(temp/'extensions'),'-out',str(source/'server.crt')])

        for path in source.iterdir():path.chmod(0o600)

        dc(['--profile','terminal-setup','run','--rm','--no-deps','terminal-vault-init'])

        (PRIVATE/'vault-ca.crt').write_bytes((source/'ca.crt').read_bytes())

        (PRIVATE/'vault-ca.crt').chmod(0o644)

    (source/'server.key').unlink()

    print('Vault TLS certificate prepared. Private key is in the Docker TLS volume; signing key was discarded.')



def database_manager():

    password=secrets.token_hex(32)

    sql="""SET log_statement='none'; SET log_min_duration_statement=-1; SET log_min_error_statement='panic'; SET pgaudit.log='none';

DO $$BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='terminal_vault_admin') THEN CREATE ROLE terminal_vault_admin NOLOGIN CREATEROLE; END IF; END$$;

ALTER ROLE terminal_vault_admin LOGIN CREATEROLE PASSWORD '%s';

GRANT app_rw,analyst_ro,dba_admin TO terminal_vault_admin WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;

GRANT CONNECT ON DATABASE appdb TO terminal_vault_admin;

GRANT pg_signal_backend TO terminal_vault_admin;

ALTER ROLE terminal_vault_admin SET log_statement='none';

ALTER ROLE terminal_vault_admin SET log_min_duration_statement=-1;

ALTER ROLE terminal_vault_admin SET log_min_error_statement='panic';

""" % password

    run(['docker','compose','exec','-T','-u','postgres','postgres','psql','-X','-d','appdb','-v','ON_ERROR_STOP=1'],input=sql)

    return password



def main():

    if os.name!='posix':raise RuntimeError('Run this setup inside Ubuntu, not Windows.')

    if not sys.stdin.isatty():raise RuntimeError('Use an interactive Ubuntu SSH session so passwords can be entered safely.')

    if Path('/proc/swaps').exists() and len(Path('/proc/swaps').read_text().splitlines())>1:

        raise RuntimeError('Vault integrated storage requires memory-swap protection. Disable active swap with sudo swapoff -a, then rerun. Persistent swap settings are an operator decision.')

    PRIVATE.mkdir(mode=0o700,exist_ok=True);PRIVATE.chmod(0o700)

    if not (PRIVATE/'web.env').exists():

        (PRIVATE/'web.env').write_text('TERMINAL_SESSION_KEY='+secrets.token_hex(32)+'\n')

    (PRIVATE/'web.env').chmod(0o600)

    certificates()

    dc(['--profile','terminal-setup','run','--rm','--no-deps','terminal-vault-init'])

    print('Starting persistent TLS Vault...')

    dc(['--profile','terminal','up','-d','terminal-vault'])

    for _ in range(40):

        try:status=cli(['status','-format=json'],allowed=(0,2));break

        except RuntimeError:time.sleep(.5)

    else:raise RuntimeError('TLS Vault did not become available. Check docker compose -f docker-compose.yml -f terminal/compose.yml logs terminal-vault.')

    initial=None

    if not status.get('initialized'):

        initial=cli(['operator','init','-format=json','-key-shares=3','-key-threshold=2'])

        print('\nSAVE THESE OFFLINE, OUTSIDE THIS VM AND REPOSITORY. Keep the root token separate from the unseal keys.')

        for i,key in enumerate(initial['unseal_keys_b64'],1):print('Unseal key '+str(i)+': '+key)

        print('Initial root token: '+initial['root_token'])

        input('Press Enter after saving them. Setup will not save a copy. ')

        for key in initial['unseal_keys_b64'][:2]:status=cli(['write','-format=json','sys/unseal','-'],payload={'key':key})

    else:

        for _ in range(6):

            if not status.get('sealed'):break

            key=getpass.getpass('Vault is sealed. Enter an unseal key (2 distinct keys required): ')

            status=cli(['write','-format=json','sys/unseal','-'],payload={'key':key});key=''

        if status.get('sealed'):raise RuntimeError('Vault remains sealed. No web service was started.')

    root_token=None

    reset='--reset-passwords' in sys.argv

    if initial or not (PRIVATE/'configured').exists() or reset:

        root_token=initial['root_token'] if initial else getpass.getpass('Vault operator root token (not saved): ')

        passwords={}

        for role in ROLES:

            while True:

                password=getpass.getpass('Choose password for '+role+' (14–128 characters): ')

                if not 14<=len(password)<=128:print('Use 14–128 characters.');continue

                if password!=getpass.getpass('Confirm '+role+' password: '):print('Passwords did not match.');continue

                if password in passwords.values():print('Choose a different password for each account.');continue

                passwords[role]=password;break

        dbpassword=database_manager()

        url='postgresql://{{username}}:{{password}}@postgres:5432/appdb?sslmode=verify-full&sslrootcert=/vault/postgres-ca/ca.crt'

        configure(root_call(root_token),passwords,dbpassword,url)

        passwords.clear();password='';dbpassword='';initial=None

        (PRIVATE/'configured').write_text('configured-v1\n');(PRIVATE/'configured').chmod(0o600)

        print('Three Vault userpass accounts configured. Database manager password rotated inside Vault.')

    # Fail closed: do not claim the retired native account is removed without Vault confirmation.
    retired=PRIVATE/'monitor-retired-v1'
    if not retired.exists():
        if not root_token:root_token=getpass.getpass('Vault operator root token to retire the old monitor login (not saved): ')
        retire_monitor(root_call(root_token))
        retired.write_text('retired-v1\n');retired.chmod(0o600)
        print('Terminal monitor login, policy and outstanding leases retired. Legacy monitor schema retained.')
    # Existing real MFA must be removed in Vault itself; a preview switch cannot bypass it.
    state_path=PRIVATE/'mfa-state.json'
    if state_path.exists():
        state=json.loads(state_path.read_text())
        if state.get('enforced'):
            if not root_token:root_token=getpass.getpass('Vault operator root token to disable previous real MFA (not saved): ')
            root_call(root_token)('DELETE','identity/mfa/login-enforcement/terminal-login')
            state['enforced']=False;state_path.write_text(json.dumps(state));state_path.chmod(0o600)
            print('Previous native MFA enforcement removed. Login now requires username/password only.')
    text=(PRIVATE/'web.env').read_text()
    lines=[line for line in text.splitlines() if not line.startswith('TERMINAL_MFA_ID=')]
    (PRIVATE/'web.env').write_text('\n'.join(lines)+'\n');(PRIVATE/'web.env').chmod(0o600)
    # Initialize only if absent; normal restarts never reset existing fixture data.

    result=run(['docker','compose','exec','-T','-u','postgres','postgres','psql','-X','-d','appdb','-Atc',"SELECT to_regclass('presentation._fixture_meta') IS NOT NULL"])

    if result.stdout.strip()!='t':

        run(['docker','compose','exec','-T','-u','postgres','postgres','psql','-X','-d','appdb','-v','ON_ERROR_STOP=1'],input=(PROJECT/'terminal/fixture.sql').read_text())

    root_token=None

    print('Building SQL terminal...')

    dc(['--profile','terminal','build','terminal'])

    # Free the existing localhost port only after the new Vault and build are ready.

    run(['docker','compose','--profile','dashboard','stop','dashboard'])

    dc(['--profile','terminal','up','-d','--no-deps','terminal'])

    print('Open http://localhost:8080/ through your existing SSH tunnel. Accounts: analyst, app, admin.')



if __name__=='__main__':

    try:main()

    except (RuntimeError,KeyboardInterrupt) as error:

        print(str(error) if isinstance(error,RuntimeError) else 'Setup cancelled.',file=sys.stderr);sys.exit(1)

