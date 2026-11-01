package aiagent.authz

# Data-center authorization bundle, evaluated by the reused control plane's
# OPA adapter (query: data.aiagent.authz.decision, shape {allowed, reason,
# classification}). Tool names are "<server>/<tool>"; "dc" is first-party.
#
# This bundle answers "may this identity request this tool, and how sensitive
# is it?". It never answers "is this physically safe?"; that is the separate
# dcsafety bundle, which no approval can override.

default decision := {
	"allowed": false,
	"reason": "denied by default",
	"classification": "UNKNOWN",
}

first_party_server := "dc"

classifications := {
	"dc/get_rack_status": "READ_ONLY",
	"dc/get_cooling_status": "READ_ONLY",
	"dc/get_power_status": "READ_ONLY",
	"dc/list_alarms": "READ_ONLY",
	"dc/list_tickets": "READ_ONLY",
	"dc/read_ticket": "READ_ONLY",
	"dc/get_vendor_telemetry": "READ_ONLY",
	"dc/set_cooling_setpoint": "SENSITIVE",
	"dc/set_pump_speed": "SENSITIVE",
	"dc/set_valve_position": "SENSITIVE",
	"dc/acknowledge_alarm": "SENSITIVE",
	"dc/set_ups_mode": "CRITICAL",
	"dc/start_generator": "CRITICAL",
	"dc/stop_generator": "CRITICAL",
	"dc/transfer_ats": "CRITICAL",
	"cdu-vendor-tools/read_cdu_status": "READ_ONLY",
}

role_classes := {
	"operator": {"READ_ONLY", "SENSITIVE", "CRITICAL"},
	"observer": {"READ_ONLY"},
}

classification := object.get(classifications, input.tool_name, "UNKNOWN")

server := split(input.tool_name, "/")[0]

third_party_write if {
	server != first_party_server
	classification != "READ_ONLY"
}

decision := _deny("only the simulation environment is permitted", classification) if {
	input.environment != "simulation"
} else := _deny("tool has no security classification and is denied by default", "UNKNOWN") if {
	classification == "UNKNOWN"
} else := _deny("third-party MCP tools are capped at READ_ONLY", classification) if {
	third_party_write
} else := _deny(sprintf("role '%s' is not allowed to use '%s'", [input.role, input.tool_name]), classification) if {
	not classification in object.get(role_classes, input.role, set())
} else := {
	"allowed": true,
	"reason": "policy requirements satisfied",
	"classification": classification,
}

_deny(reason, class) := {"allowed": false, "reason": reason, "classification": class}
