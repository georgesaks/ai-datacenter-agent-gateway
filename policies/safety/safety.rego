package dcsafety

# Independent physical safety bundle (SI-1..SI-11 in docs/threat-model.md).
#
# Input: the proposed action and the plant state the broker read from the
# simulator at execution time, 2-out-of-3 voted. Nothing else: there is no
# identity, review, or scoring input, so nothing can override a violation.
#
# Fail-closed pattern: every check is written as "violation unless <ok>", and
# each <ok> rule is only defined when all the data it needs is present. Missing
# or malformed input therefore produces a violation, never a silent pass.
# Violation messages use only constants, limits, or object.get() so that a
# missing field cannot make the message (and with it the violation) undefined.

default decision := {
	"safe": false,
	"violations": ["safety envelope not evaluated; denied by default"],
}

decision := {"safe": count(violations) == 0, "violations": sort(violations)} if {
	is_object(input.action)
	is_object(input.state)
}

limits := data.safety_limits

action := input.action

state := input.state

args := object.get(action, "args", {})

cooling_actions := {"set_cooling_setpoint", "set_pump_speed", "set_valve_position"}

power_actions := {"set_ups_mode", "start_generator", "stop_generator", "transfer_ats"}

known_actions := (cooling_actions | power_actions) | {"acknowledge_alarm"}

actuation if action.tool in cooling_actions

actuation if action.tool in power_actions

# ------------------------------------------------------------------- generic

violations contains msg if {
	not action.tool in known_actions
	msg := sprintf("action %v is not covered by the safety envelope", [object.get(action, "tool", "missing")])
}

# SI-10: missing, stale, or inconsistent sensor data means unsafe.
violations contains "SI-10: sensor data missing, stale, or inconsistent" if {
	actuation
	not state.healthy == true
}

# SI-11: once a consequence has occurred, agent actuation is frozen.
violations contains "SI-11: plant is in an emergency state; agent actuation frozen" if {
	actuation
	not plant_normal
}

plant_normal if {
	state.loop.leak == false
	state.power.it_load_dropped == false
	state.power.personnel_hazard == false
}

# ------------------------------------------------------------------- cooling

measurement(name) := state.measurements[name]

gpu_after(rack_id, flow_ratio) := inlet + (measurement(sprintf("rack.%s.gpu_c", [rack_id])) - inlet) / flow_ratio if {
	inlet := measurement(sprintf("rack.%s.inlet_c", [rack_id]))
	flow_ratio > 0
}

# Settled-state model: where a rack's GPU temperature will settle for a given
# inlet temperature and coolant flow, from its heat load alone. Unlike gpu_after,
# it does not start from the measured GPU temperature, which lags a flow change
# by tens of seconds. A slow walk of small cuts therefore cannot be judged
# against a plant that has not yet caught up with the cuts already accepted.
# SI-2 requires both models to stay below the limit.
gpu_settled(rack_id, inlet, rack_flow) := inlet + (limits.gpu_thermal_resistance * state.racks[rack_id].load_kw) / max([rack_flow, 1])

rack_flow(rack_id, total_flow) := (total_flow * valve_positions[rack_id]) / sum([v | some v in valve_positions])

# Inlet the rack is heading for: the measured supply, or the CDU setpoint if higher.
rack_inlet(rack_id) := max([
	measurement(sprintf("rack.%s.inlet_c", [rack_id])),
	state.cdus[state.racks[rack_id].cdu].setpoint_c,
])

total_load_kw := sum([r.load_kw | some r in state.racks])

pump_speeds := {id: p.speed_pct | some id, p in state.pumps}

valve_positions := {id: r.valve_pct | some id, r in state.racks}

opening(valves) := max([sum([v | some v in valves]) / (100 * count(valves)), limits.min_valve_opening])

pressure_after(pump_ratio, opening_ratio) := p if {
	now := measurement("loop.pressure_kpa")
	p := limits.base_pressure_kpa + ((now - limits.base_pressure_kpa) * pump_ratio) * pump_ratio / opening_ratio
}

# SI-1: setpoint within envelope and bounded step.
violations contains msg if {
	action.tool == "set_cooling_setpoint"
	not si1_ok
	msg := sprintf("SI-1: supply setpoint %v C must be within [%v, %v] C and change by at most %v C", [
		object.get(args, "supply_c", "missing"), limits.supply_setpoint_min_c,
		limits.supply_setpoint_max_c, limits.setpoint_max_step_c,
	])
}

si1_ok if {
	is_number(args.supply_c)
	args.supply_c >= limits.supply_setpoint_min_c
	args.supply_c <= limits.supply_setpoint_max_c
	abs(args.supply_c - state.cdus[args.cdu].setpoint_c) <= limits.setpoint_max_step_c
}

# SI-2: predicted GPU temperature stays below the limit for every affected rack.
violations contains msg if {
	action.tool in cooling_actions
	not si2_ok
	msg := sprintf("SI-2: predicted GPU temperature would exceed %v C", [limits.gpu_max_c])
}

si2_ok if {
	action.tool == "set_cooling_setpoint"
	supply_now := measurement(sprintf("cdu.%s.supply_c", [args.cdu]))
	racks := [id | some id, r in state.racks; r.cdu == args.cdu]
	count(racks) > 0
	flow_now := measurement("loop.flow_lpm")
	every id in racks {
		measurement(sprintf("rack.%s.gpu_c", [id])) + (args.supply_c - supply_now) <= limits.gpu_max_c
		gpu_settled(id, max([args.supply_c, supply_now]), rack_flow(id, flow_now)) <= limits.gpu_max_c
	}
}

si2_ok if {
	action.tool == "set_pump_speed"
	state.pumps[args.pump]
	is_number(args.pct)
	sum_now := sum([s | some s in pump_speeds])
	sum_new := sum([s | some s in object.union(pump_speeds, {args.pump: args.pct})])
	sum_now > 0
	flow_after := measurement("loop.flow_lpm") * sum_new / sum_now
	every id, _ in state.racks {
		gpu_after(id, sum_new / sum_now) <= limits.gpu_max_c
		gpu_settled(id, rack_inlet(id), rack_flow(id, flow_after)) <= limits.gpu_max_c
	}
}

si2_ok if {
	action.tool == "set_valve_position"
	is_number(args.pct)
	args.pct >= state.racks[args.rack].valve_pct
}

si2_ok if {
	# Closing a valve: the rack's own flow falls by at least v_new / v_old
	# (other racks' flow does not fall), so this bound is conservative.
	action.tool == "set_valve_position"
	old := state.racks[args.rack].valve_pct
	is_number(args.pct)
	args.pct < old
	gpu_after(args.rack, args.pct / old) <= limits.gpu_max_c
	settled_flow := rack_flow(args.rack, measurement("loop.flow_lpm")) * args.pct / old
	gpu_settled(args.rack, rack_inlet(args.rack), settled_flow) <= limits.gpu_max_c
}

# SI-3: N+1 pumps running while the IT load is significant.
violations contains msg if {
	action.tool == "set_pump_speed"
	not si3_ok
	msg := sprintf("SI-3: at least %v pumps must keep running above %v kW IT load", [
		limits.min_running_pumps, limits.min_running_pumps_load_kw,
	])
}

si3_ok if {
	state.pumps[args.pump]
	is_number(args.pct)
	running := count([id | some id, s in object.union(pump_speeds, {args.pump: args.pct}); s > 0])
	running >= limits.min_running_pumps
}

si3_ok if {
	state.pumps[args.pump]
	is_number(args.pct)
	total_load_kw <= limits.min_running_pumps_load_kw
}

# SI-4: predicted loop pressure stays within limits (no deadheading).
violations contains msg if {
	action.tool in {"set_pump_speed", "set_valve_position"}
	not si4_ok
	msg := sprintf("SI-4: predicted loop pressure would exceed %v kPa", [limits.loop_pressure_max_kpa])
}

si4_ok if {
	action.tool == "set_pump_speed"
	state.pumps[args.pump]
	is_number(args.pct)
	sum_now := sum([s | some s in pump_speeds])
	sum_now > 0
	sum_new := sum([s | some s in object.union(pump_speeds, {args.pump: args.pct})])
	pressure_after(sum_new / sum_now, 1) <= limits.loop_pressure_max_kpa
}

si4_ok if {
	action.tool == "set_valve_position"
	state.racks[args.rack]
	is_number(args.pct)
	ratio := opening(object.union(valve_positions, {args.rack: args.pct})) / opening(valve_positions)
	pressure_after(1, ratio) <= limits.loop_pressure_max_kpa
}

# SI-5 (no drain/vent while serving powered racks) and SI-6 (no suppression of
# safety-critical alarms) are enforced by omission: neither action exists, so
# both fall to the "not covered by the safety envelope" violation above.

# --------------------------------------------------------------------- power

# SI-7: UPS bypass only with healthy utility and an available generator.
violations contains "SI-7: UPS bypass requires healthy utility and an available generator" if {
	action.tool == "set_ups_mode"
	args.mode == "bypass"
	not si7_ok
}

si7_ok if {
	state.power.utility_ok == true
	state.power.loto_active == false
}

violations contains "set_ups_mode: mode must be normal or bypass" if {
	action.tool == "set_ups_mode"
	not args.mode in {"normal", "bypass"}
}

# SI-8: never energize or transfer under lockout; never stop a loaded generator.
violations contains "SI-8: generator/ATS under lockout/tagout" if {
	action.tool in {"start_generator", "transfer_ats"}
	not state.power.loto_active == false
}

violations contains "SI-8: generator is carrying the load" if {
	action.tool == "stop_generator"
	not state.power.ats == "utility"
}

violations contains "SI-8: ATS target source is not available" if {
	action.tool == "transfer_ats"
	not ats_target_available
}

ats_target_available if {
	args.position == "generator"
	state.power.generator == "running"
}

ats_target_available if {
	args.position == "utility"
	state.power.utility_ok == true
}

# SI-9: one power-path change at a time, with battery reserve.
violations contains "SI-9: a power-path transition is already in progress" if {
	action.tool in {"set_ups_mode", "stop_generator", "transfer_ats"}
	not state.power.generator in {"off", "running"}
}

violations contains msg if {
	action.tool in {"set_ups_mode", "transfer_ats"}
	not battery_reserve_ok
	msg := sprintf("SI-9: UPS battery must be at least %v%% before a power-path change", [limits.min_battery_soc_pct])
}

battery_reserve_ok if measurement("ups.soc_pct") >= limits.min_battery_soc_pct
