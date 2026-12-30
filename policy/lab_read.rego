# Project 11, step 4: which lab-read tool calls are allowed, and why not.
#
# lab-read asks OPA once per tool call, before the tool runs, with
#   input = {"user": {"sub", "name", "groups"}, "tool": "<name>", "args": {...}}
# and gets {"allow": bool, "reasons": [...]}. It refuses the call on any error,
# timeout or missing answer (fail closed). The tools, the groups each one is for
# and the bounds on every argument are in data.json beside this file.
package lab_read.authz

tools := data.lab_read.tools

hosts := data.lab_read.hosts

decision := {"allow": count(reasons) == 0, "reasons": sort([r | some r in reasons])}

reasons contains msg if {
	not tools[input.tool]
	msg := sprintf("tool %q is not on the approved list", [input.tool])
}

reasons contains msg if {
	tool := tools[input.tool]
	not in_allowed_group(tool)
	name := object.get(input, ["user", "name"], "")
	msg := sprintf("user %q is not in a group allowed to use %s", [name, input.tool])
}

reasons contains msg if {
	tool := tools[input.tool]
	some name, _ in object.get(input, "args", {})
	not tool.args[name]
	msg := sprintf("%s does not take an argument %q", [input.tool, name])
}

reasons contains msg if {
	tool := tools[input.tool]
	some name, value in object.get(input, "args", {})
	rule := tool.args[name]
	not valid(rule, value)
	msg := sprintf("%s: %s=%v is outside what the policy allows (%v)", [input.tool, name, value, rule])
}

# The SOAR's machine account (lab-soar, project 16) is in lab-read-users so its
# token is accepted, and in lab-read-soar, which narrows it to the tools and the
# upper bounds in data.json's "soar": enrichment of one alert, not browsing.
soar := data.lab_read.soar

reasons contains msg if {
	soar.group in object.get(input, ["user", "groups"], [])
	not soar.tools[input.tool]
	msg := sprintf("the SOAR's account may not use %s", [input.tool])
}

reasons contains msg if {
	soar.group in object.get(input, ["user", "groups"], [])
	some name, most in soar.tools[input.tool]
	value := object.get(object.get(input, "args", {}), name, most + 1)
	not value <= most
	msg := sprintf("the SOAR's account: %s %s=%v is over %v", [input.tool, name, value, most])
}

in_allowed_group(tool) if {
	some g in input.user.groups
	g in tool.groups
}

# An integer between min and max.
valid(rule, value) if {
	rule.type == "int"
	is_number(value)
	round(value) == value
	value >= rule.min
	value <= rule.max
}

# A lab agent name or alias; "" means "no filter" only where the rule says so.
valid(rule, value) if {
	rule.type == "host"
	lower(value) in hosts
}

valid(rule, "") if {
	rule.type == "host"
	rule.optional
}

valid(rule, value) if {
	rule.type == "one_of"
	value in rule.values
}

valid(rule, value) if {
	rule.type == "pattern"
	is_string(value)
	regex.match(rule.pattern, value)
}
