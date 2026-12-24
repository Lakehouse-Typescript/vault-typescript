path "secret/*" {
capabilities = ["read","list"]
  }
# comment
path "x" { capabilities=["deny"]
 allowed_parameters = { "*" = [] } }
