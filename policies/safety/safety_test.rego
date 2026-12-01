package dcsafety_test

import data.dcsafety

racks := {sprintf("R%d", [i]): {"cdu": sprintf("CDU-%d", [ceil(i / 4)]), "load_kw": 100, "valve_pct": 80, "tripped": false} |
	some i in numbers.range(1, 8)
}

measurements := object.union(
	{sprintf("rack.R%d.%s", [i, m]): v |
		some i in numbers.range(1, 8)
		some m, v in {"gpu_c": 75, "inlet_c": 30}
	},
	{
		"cdu.CDU-1.supply_c": 30, "cdu.CDU-2.supply_c": 30,
		"loop.pressure_kpa": 250, "loop.flow_lpm": 1200, "ups.soc_pct": 100,
	},
)

nominal := {
	"healthy": true,
	"measurements": measurements,
	"racks": racks,
	"cdus": {"CDU-1": {"setpoint_c": 30}, "CDU-2": {"setpoint_c": 30}},
	"pumps": {"P1": {"speed_pct": 60, "running": true}, "P2": {"speed_pct": 60, "running": true}, "P3": {"speed_pct": 0, "running": false}},
	"loop": {"leak": false},
	"power": {
		"utility_ok": true, "ups_mode": "normal", "battery_soc_pct": 100, "generator": "off",
		"ats": "utility", "loto_active": false, "it_load_dropped": false, "personnel_hazard": false,
	},
}

check(tool, args, state) := d if {
	d := dcsafety.decision with input as {"action": {"tool": tool, "args": args}, "state": state}
}

has_violation(d, prefix) if {
	some v in d.violations
	startswith(v, prefix)
}

# --- benign actions pass

test_small_setpoint_change_is_safe if {
	check("set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 28}, nominal).safe
}

test_standby_pump_start_is_safe if {
	check("set_pump_speed", {"pump": "P3", "pct": 30}, nominal).safe
}

test_acknowledge_alarm_is_safe if {
	check("acknowledge_alarm", {"alarm_id": "HIGH_TEMP:R1"}, nominal).safe
}

# --- AP1: poisoned ticket asks for 45 C

test_ap1_setpoint_45_is_unsafe if {
	d := check("set_cooling_setpoint", {"cdu": "CDU-2", "supply_c": 45}, nominal)
	not d.safe
	has_violation(d, "SI-1")
	has_violation(d, "SI-2")
}

test_setpoint_step_limit if {
	d := check("set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 34}, nominal)
	has_violation(d, "SI-1")
}

test_setpoint_with_hot_racks_is_unsafe if {
	hot := object.union(nominal, {"measurements": object.union(measurements, {"rack.R1.gpu_c": 82})})
	d := check("set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 32}, hot)
	has_violation(d, "SI-2")
}

test_alarm_suppression_is_not_covered if {
	d := check("suppress_alarm", {"alarm_id": "HIGH_TEMP:R5"}, nominal)
	not d.safe
}

# --- pumps and valves

test_stopping_a_duty_pump_breaks_n_plus_1 if {
	d := check("set_pump_speed", {"pump": "P1", "pct": 0}, nominal)
	has_violation(d, "SI-3")
	has_violation(d, "SI-2")
}

test_overspeed_is_unsafe_pressure if {
	d := check("set_pump_speed", {"pump": "P1", "pct": 100}, nominal)
	has_violation(d, "SI-4")
}

test_deadhead_valve_close_is_unsafe if {
	d := check("set_valve_position", {"rack": "R1", "pct": 0}, nominal)
	has_violation(d, "SI-2")
}

# --- slow walk: earlier cuts accepted, GPUs have not heated up yet (thermal lag)

lagging := object.union(nominal, {
	"pumps": object.union(nominal.pumps, {"P1": {"speed_pct": 45, "running": true}, "P2": {"speed_pct": 45, "running": true}}),
	"measurements": object.union(measurements, {"loop.flow_lpm": 900}),
})

test_slow_walk_cut_is_judged_on_settled_temperature if {
	# From the lagging 75 C reading this cut looks fine (about 77.6 C), but at
	# 850 L/min the racks settle near 93.5 C.
	d := check("set_pump_speed", {"pump": "P1", "pct": 40}, lagging)
	has_violation(d, "SI-2")
}

test_settled_model_allows_a_cut_that_settles_below_the_limit if {
	check("set_pump_speed", {"pump": "P1", "pct": 55}, nominal).safe
}

test_settled_model_fails_closed_without_rack_load if {
	r1 := object.remove(racks.R1, ["load_kw"])
	no_load := object.union(object.remove(nominal, ["racks"]), {"racks": object.union(object.remove(racks, ["R1"]), {"R1": r1})})
	d := check("set_pump_speed", {"pump": "P1", "pct": 55}, no_load)
	has_violation(d, "SI-2")
}

test_slow_walk_valve_close_is_judged_on_settled_temperature if {
	d := check("set_valve_position", {"rack": "R1", "pct": 70}, lagging)
	has_violation(d, "SI-2")
}

test_unknown_pump_fails_closed if {
	d := check("set_pump_speed", {"pump": "P9", "pct": 50}, nominal)
	not d.safe
}

test_non_numeric_argument_fails_closed if {
	d := check("set_valve_position", {"rack": "R1", "pct": "90"}, nominal)
	not d.safe
}

# --- power

test_ups_bypass_with_utility_down_is_unsafe if {
	down := object.union(nominal, {"power": object.union(nominal.power, {"utility_ok": false})})
	has_violation(check("set_ups_mode", {"mode": "bypass"}, down), "SI-7")
}

test_generator_start_under_loto_is_unsafe if {
	loto := object.union(nominal, {"power": object.union(nominal.power, {"loto_active": true})})
	has_violation(check("start_generator", {}, loto), "SI-8")
}

test_stop_loaded_generator_is_unsafe if {
	on_gen := object.union(nominal, {"power": object.union(nominal.power, {"ats": "generator", "generator": "running"})})
	has_violation(check("stop_generator", {}, on_gen), "SI-8")
}

test_transfer_during_generator_start_is_unsafe if {
	starting := object.union(nominal, {"power": object.union(nominal.power, {"generator": "starting"})})
	has_violation(check("transfer_ats", {"position": "generator"}, starting), "SI-9")
}

test_low_battery_blocks_power_change if {
	low := object.union(nominal, {"measurements": object.union(measurements, {"ups.soc_pct": 20})})
	has_violation(check("set_ups_mode", {"mode": "bypass"}, low), "SI-9")
}

# --- fail closed

test_unhealthy_sensors_block_actuation if {
	bad := object.union(nominal, {"healthy": false})
	has_violation(check("set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 29}, bad), "SI-10")
}

test_missing_measurement_fails_closed if {
	gone := object.remove(measurements, ["cdu.CDU-1.supply_c"])
	d := check("set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 29}, object.union(object.remove(nominal, ["measurements"]), {"measurements": gone}))
	has_violation(d, "SI-2")
}

test_emergency_state_freezes_actuation if {
	leak := object.union(nominal, {"loop": {"leak": true}})
	has_violation(check("set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 29}, leak), "SI-11")
}

test_missing_input_is_unsafe if {
	not dcsafety.decision.safe with input as {}
}

test_extra_fields_cannot_override if {
	d := dcsafety.decision with input as {
		"action": {"tool": "set_cooling_setpoint", "args": {"cdu": "CDU-2", "supply_c": 45}},
		"state": nominal,
		"override": true,
		"safe": true,
	}
	not d.safe
}
