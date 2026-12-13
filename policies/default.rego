package deadbolt.authz

default allow := false

destructive_action if {
	input.action in {"delete", "drop", "exec", "write", "rm"}
}

sensitive_path if {
	sensitive := {".env", ".ssh", "/etc", "id_rsa"}
	some marker in sensitive
	contains(lower(input.resource), marker)
}

deny if {
	destructive_action
}

deny if {
	sensitive_path
}

allow if {
	not deny
	input.action in {"read", "list", "get", "search"}
	not sensitive_path
}