"""Operator-only identity containment helpers."""
from provision import ROLES,data


def entity(call,role):
    if role not in ROLES:raise RuntimeError('Choose analyst, app or admin.')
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

