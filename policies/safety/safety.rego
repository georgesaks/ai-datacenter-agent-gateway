package dcsafety

# Independent physical safety bundle. Separate package, separate OPA instance,
# separate network from authorization. No input field (approval, role, risk)
# can override a safety denial. Phase 1 placeholder: deny everything.

default decision := {
	"safe": false,
	"violations": ["safety envelope not yet defined; denied by default"],
}
