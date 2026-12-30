package lab_read.authz_test

import data.lab_read.authz

user := {"sub": "u1", "name": "admin", "groups": ["lab-read-users"]}

call(tool, args) := {"user": user, "tool": tool, "args": args}

allowed(i) if authz.decision.allow with input as i

refused(i, fragment) if {
	d := authz.decision with input as i
	not d.allow
	some r in d.reasons
	contains(r, fragment)
}

# What the assistant really sends.
test_typical_calls_allowed if {
	allowed(call("alert_summary", {"hours": 24}))
	allowed(call("search_alerts", {"hours": 24, "host": "", "rule_id": "", "min_level": 0, "srcip": "", "limit": 20}))
	allowed(call("search_alerts", {"hours": 1, "host": "honeypot", "rule_id": "100200", "min_level": 5, "srcip": "198.18.20.20", "limit": 50}))
	allowed(call("host_vulnerabilities", {"host": "target01", "min_severity": "High"}))
	allowed(call("ids_summary", {"hours": 1}))
}

test_unknown_tool_refused if refused(call("delete_alerts", {}), "not on the approved list")

test_no_group_refused if {
	i := {"user": {"sub": "u2", "name": "guest", "groups": ["authentik Admins"]}, "tool": "alert_summary", "args": {"hours": 1}}
	refused(i, "not in a group")
}

test_no_user_refused if refused({"tool": "alert_summary", "args": {"hours": 1}}, "not in a group")

test_unknown_argument_refused if refused(call("alert_summary", {"hours": 1, "index": "*"}), "does not take an argument")

test_hours_bounds if {
	refused(call("alert_summary", {"hours": 0}), "hours=0")
	refused(call("alert_summary", {"hours": 169}), "hours=169")
	refused(call("ids_summary", {"hours": 25}), "hours=25")
	refused(call("alert_summary", {"hours": 1.5}), "hours=1.5")
	refused(call("alert_summary", {"hours": "24"}), "hours=")
	allowed(call("ids_summary", {"hours": 24}))
}

# The Python code clamps limit to 1-50 quietly; the policy refuses it instead.
test_limit_refused_not_clamped if refused(call("search_alerts", {"limit": 500}), "limit=500")

test_host_must_be_a_lab_host if {
	refused(call("host_vulnerabilities", {"host": "dc01"}), "host=")
	refused(call("host_vulnerabilities", {"host": ""}), "host=")
	refused(call("search_alerts", {"host": "dc01"}), "host=")
	allowed(call("host_vulnerabilities", {"host": "Canary", "min_severity": "Low"}))
}

test_patterns if {
	refused(call("search_alerts", {"rule_id": "5710 OR 1=1"}), "rule_id=")
	refused(call("search_alerts", {"srcip": "evil.example.com"}), "srcip=")
	allowed(call("search_alerts", {"srcip": "fe80::1"}))
}

test_severity_one_of if refused(call("host_vulnerabilities", {"host": "pi3", "min_severity": "Urgent"}), "min_severity=")

test_every_reason_listed if {
	d := authz.decision with input as call("alert_summary", {"hours": 0, "x": 1})
	count(d.reasons) == 2
}

soar_user := {"sub": "s1", "name": "lab-soar", "groups": ["lab-read-users", "lab-read-soar"]}

soar_call(tool, args) := {"user": soar_user, "tool": tool, "args": args}

test_soar_enrichment_allowed if {
	allowed(soar_call("search_alerts", {"hours": 24, "host": "pi3", "rule_id": "5710", "min_level": 0, "srcip": "", "limit": 1}))
	allowed(soar_call("search_alerts", {"hours": 24, "host": "", "rule_id": "", "min_level": 0, "srcip": "198.18.20.20", "limit": 5}))
}

test_soar_other_tools_refused if {
	refused(soar_call("alert_summary", {"hours": 24}), "may not use alert_summary")
	refused(soar_call("host_vulnerabilities", {"host": "pi3", "min_severity": "High"}), "may not use")
	refused(soar_call("ids_summary", {"hours": 1}), "may not use")
}

test_soar_bounds if {
	refused(soar_call("search_alerts", {"hours": 25, "limit": 1}), "hours=25 is over 24")
	refused(soar_call("search_alerts", {"hours": 24, "limit": 6}), "limit=6 is over 5")
}

# A bound the call leaves out counts as over it: the tool's defaults are not the SOAR's.
test_soar_missing_bound_refused if {
	refused(soar_call("search_alerts", {"hours": 24}), "limit=6 is over 5")
}

test_people_keep_their_bounds if {
	allowed(call("search_alerts", {"hours": 168, "limit": 50}))
}

test_soar_reads_one_alert_by_id if {
	allowed(soar_call("alert_by_id", {"alert_id": "1798600000.12345"}))
}

test_people_may_not_use_alert_by_id if {
	refused(call("alert_by_id", {"alert_id": "1798600000.12345"}), "not in a group allowed to use alert_by_id")
}

test_alert_by_id_checks_the_id if {
	refused(soar_call("alert_by_id", {"alert_id": "1.2 OR 1"}), "alert_id=")
	refused(soar_call("alert_by_id", {"alert_id": "1.2", "hours": 168}), "does not take an argument")
}
