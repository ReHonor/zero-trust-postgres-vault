ui = false
disable_mlock = true
api_addr = "https://terminal-vault:8200"
cluster_addr = "https://terminal-vault:8201"
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/vault/tls/server.crt"
  tls_key_file = "/vault/tls/server.key"
  tls_min_version = "tls12"
}
storage "raft" {
  path = "/vault/data"
  node_id = "terminal-vault-1"
}
