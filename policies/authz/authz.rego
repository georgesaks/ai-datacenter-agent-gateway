package aiagent.authz

# Data-center authorization bundle, evaluated by the reused control plane's
# OPA adapter (query: data.aiagent.authz.decision). Phase 1 placeholder:
# everything is denied until Phase 2 adds roles, tools, and classifications.

default decision := {
	"allowed": false,
	"reason": "data-center authorization policy not yet defined; denied by default",
	"classification": "UNKNOWN",
}
