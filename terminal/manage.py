#!/usr/bin/env python3
"""Separate SSH/operator tool. Database admin login has no access to this authority."""
import argparse,getpass,json,os,re,sys,time
from pathlib import Path
from bootstrap import PRIVATE,PROJECT,run,root_call
from account_ops import contain,enable
from provision import ROLES

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['contain','enable','reset-data','reset-password','mfa-off'])
    parser.add_argument('account',nargs='?',choices=list(ROLES))
    args=parser.parse_args()
    if os.name!='posix' or not sys.stdin.isatty():raise RuntimeError('Use an interactive Ubuntu SSH session.')
    if args.action=='reset-data':
        if args.account:raise RuntimeError('reset-data does not take an account.')
        run(['docker','compose','exec','-T','-u','postgres','postgres','psql','-X','-d','appdb','-v','ON_ERROR_STOP=1'],input=(PROJECT/'terminal/fixture.sql').read_text())
        print('Only presentation.customers/orders were reset to the fixed fake dataset. Existing public tables were untouched.');return
    if args.action=='mfa-off':
        if args.account:raise RuntimeError('mfa-off does not take an account.')
        token=getpass.getpass('Vault operator root token (not saved): ')
        root_call(token)('DELETE','identity/mfa/login-enforcement/terminal-login')
        state_path=PRIVATE/'mfa-state.json'
        if state_path.exists():
            state=json.loads(state_path.read_text());state['enforced']=False
            state_path.write_text(json.dumps(state));state_path.chmod(0o600)
        token='';print('Terminal native MFA enforcement removed. The login preview controls do not provide protection.');return
    if not args.account:raise RuntimeError('Choose an account.')
    token=getpass.getpass('Vault operator root token (stdin only, not saved): ')
    call=root_call(token)
    if args.action=='contain':
        result=contain(call,args.account)
        print('Account '+args.account+' disabled in Vault. Token revocations requested: '+str(result['revocations_requested'])+'.')
        print('Try a command in its existing terminal, then try a new login. Other entities were not changed.')
    elif args.action=='reset-password':
        contain(call,args.account)
        while True:
            password=getpass.getpass('New password (14–128 characters): ')
            if not 14<=len(password)<=128:continue
            if password==getpass.getpass('Confirm new password: '):break
        call('POST','auth/userpass/users/'+args.account+'/password',{'password':password})
        password='';print('Password changed. Account remains disabled. Explicitly enable it when ready.')
    elif args.action=='enable':
        enable(call,args.account);print('Account enabled. Sign in again with username and password. Previously revoked tokens stay revoked.')
    token=''

if __name__=='__main__':
    try:main()
    except (RuntimeError,KeyboardInterrupt) as error:
        print(str(error) if isinstance(error,RuntimeError) else 'Cancelled.',file=sys.stderr);sys.exit(1)
