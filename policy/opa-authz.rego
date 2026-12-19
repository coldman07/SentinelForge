package system.authz

import rego.v1

default allow := false

# OPA's TLS authenticator exposes the certificate's subject as the identity.
allow if {
    input.identity == "CN=client-gateway"
    input.method == "POST"
    input.path == ["v1", "data", "sentinelforge", "response", "decision"]
}
