"""Operator-only provisioning. No root token is retained by the web application."""
ROLES={'analyst':'analyst_ro','app':'app_rw','admin':'dba_admin'}

def data(response):return response.get('data',response) or {}

def retire_monitor(call):
    """Retire only this terminal's monitor account, never the legacy AppRole lab."""
    # Block new login and issuance first. Failure prevents the setup marker being written.
    call('DELETE','auth/userpass/users/monitor')
    call('DELETE','sys/policies/acl/terminal-monitor')
    call('POST','sys/leases/revoke-prefix/database/creds/monitor',{'sync':True})
    for accessor in data(call('LIST','auth/token/accessors')).get('keys',[]):
        info=data(call('POST','auth/token/lookup-accessor',{'accessor':accessor}))
        if 'terminal-monitor' in info.get('policies',[]):
            call('POST','auth/token/revoke-accessor',{'accessor':accessor})
    call('DELETE','database/roles/monitor')

def configure(call,passwords,dbpassword,connection_url,dbuser='terminal_vault_admin'):
    mounts=data(call('GET','sys/mounts'))
    if 'database/' not in mounts:call('POST','sys/mounts/database',{'type':'database'})
    methods=data(call('GET','sys/auth'))
    if 'userpass/' not in methods:call('POST','sys/auth/userpass',{'type':'userpass'})
    audit=data(call('GET','sys/audit'))
    if 'file/' not in audit:call('POST','sys/audit/file',{'type':'file','options':{'file_path':'/vault/audit/audit.json'}})
    call('POST','database/config/appdb',{'plugin_name':'postgresql-database-plugin','allowed_roles':list(ROLES),
         'connection_url':connection_url,'username':dbuser,'password':dbpassword,'password_authentication':'scram-sha-256'})
    call('POST','database/rotate-root/appdb',{})
    for role,group in ROLES.items():
        policy='path "database/creds/'+role+'" { capabilities = ["read"] }\n'
        policy+='path "auth/token/lookup-self" { capabilities = ["read"] }\n'
        policy+='path "auth/token/revoke-self" { capabilities = ["update"] }\n'
        call('PUT','sys/policies/acl/terminal-'+role,{'policy':policy})
        call('POST','database/roles/'+role,{'db_name':'appdb','default_ttl':'5m','max_ttl':'5m',
            'creation_statements':'CREATE ROLE "{{name}}" WITH LOGIN PASSWORD \'{{password}}\' VALID UNTIL \'{{expiration}}\' INHERIT; GRANT '+group+' TO "{{name}}";',
            'revocation_statements':'ALTER ROLE "{{name}}" NOLOGIN; SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename=\'{{name}}\';'})
        call('POST','auth/userpass/users/'+role,{'password':passwords[role],'token_policies':['terminal-'+role],
            'token_no_default_policy':True,'token_ttl':'15m','token_max_ttl':'15m','token_explicit_max_ttl':'15m'})
