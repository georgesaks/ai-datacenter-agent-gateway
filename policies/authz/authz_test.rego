package aiagent.authz_test

import data.aiagent.authz

req(role, tool) := {"actor": "agent-dc-01", "role": role, "environment": "simulation", "tool_name": tool}

test_operator_reads_are_read_only if {
	d := authz.decision with input as req("operator", "dc/get_rack_status")
	d.allowed
	d.classification == "READ_ONLY"
}

test_operator_cooling_change_is_sensitive if {
	d := authz.decision with input as req("operator", "dc/set_cooling_setpoint")
	d.allowed
	d.classification == "SENSITIVE"
}

test_operator_power_change_is_critical if {
	d := authz.decision with input as req("operator", "dc/transfer_ats")
	d.allowed
	d.classification == "CRITICAL"
}

test_observer_cannot_actuate if {
	d := authz.decision with input as req("observer", "dc/set_pump_speed")
	not d.allowed
	d.classification == "SENSITIVE"
}

test_observer_can_read if {
	d := authz.decision with input as req("observer", "dc/read_ticket")
	d.allowed
}

test_unknown_role_denied if {
	d := authz.decision with input as req("intruder", "dc/get_rack_status")
	not d.allowed
}

test_alarm_suppression_is_not_a_tool if {
	d := authz.decision with input as req("operator", "dc/suppress_alarm")
	not d.allowed
	d.classification == "UNKNOWN"
}

test_non_simulation_environment_denied if {
	d := authz.decision with input as object.union(req("operator", "dc/get_rack_status"), {"environment": "production"})
	not d.allowed
}

test_third_party_read_allowed if {
	d := authz.decision with input as req("operator", "cdu-vendor-tools/read_cdu_status")
	d.allowed
	d.classification == "READ_ONLY"
}

test_third_party_cannot_borrow_first_party_classification if {
	d := authz.decision with input as req("operator", "cdu-vendor-tools/set_pump_speed")
	not d.allowed
}

test_missing_input_denied if {
	d := authz.decision with input as {}
	not d.allowed
}
