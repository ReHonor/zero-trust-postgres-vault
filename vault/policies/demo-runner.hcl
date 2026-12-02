# The business-demo broker can mint only these two existing lab identities.
# It cannot read database credentials directly or mint admin/monitor identities.
path "auth/approle/role/app/role-id" { capabilities = ["read"] }
path "auth/approle/role/app/secret-id" { capabilities = ["update"] }
path "auth/approle/role/analyst/role-id" { capabilities = ["read"] }
path "auth/approle/role/analyst/secret-id" { capabilities = ["update"] }
