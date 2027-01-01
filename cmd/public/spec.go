package main

import "encoding/json"

var spec = describe()

func describe() []byte {
	paths := obj{}
	auth := obj{"runner": []string{}}
	add := func(id, path, summary string, fields []string, properties obj, security obj) {
		for _, key := range fields {
			if _, ok := properties[key]; !ok {
				properties[key] = obj{"type": "string", "minLength": 1}
			}
			if key == "password" || key == "otp" {
				properties[key] = obj{"type": "string", "writeOnly": true}
			}
			if key == "confirm" {
				properties[key] = obj{"type": "boolean", "enum": []bool{true}}
			}
		}
		schema := obj{"type": "object", "properties": properties, "additionalProperties": false}
		if len(fields) > 0 {
			schema["required"] = fields
		}
		paths["/v1/"+path] = obj{"post": obj{"operationId": id, "summary": summary, "security": []obj{security}, "requestBody": obj{"required": true, "content": obj{"application/json": obj{"schema": schema}}}, "responses": obj{"200": obj{"description": "Verified operation result"}, "400": obj{"description": "Invalid request"}, "403": obj{"description": "Runner access denied"}, "502": obj{"description": "Verification failed. Reconcile any writes before retrying."}}}}
	}
	session := obj{"runner": []string{}, "resource": []string{}}
	add("directory", "directory", "Count same-organization agents and optionally require an exact agentRef", []string{"tenant"}, obj{"name": obj{"type": "string"}}, session)
	add("probeJob", "probe-job", "Preview or run fixed anonymous discovery in a short-lived tenant Job", []string{"tenant", "namespace"}, obj{"confirm": obj{"type": "boolean"}}, session)
	add("discovery", "discovery", "Validate public discovery and anonymous denial", nil, obj{}, auth)
	add("signup", "signup", "Create a pending test account and verify login denial", []string{"email", "password", "confirm"}, obj{}, auth)
	add("verify", "verify", "Verify mailbox OTP and login. Close both sessions", []string{"email", "otp", "password", "userId", "confirm"}, obj{}, auth)
	add("login", "login", "Verify identity and logout with refresh denial", []string{"email", "password", "userId"}, obj{}, auth)
	add("context", "context", "Verify identity and selected organization", []string{"tenant", "userId"}, obj{}, session)
	add("selectOrganization", "select", "Change account-wide selection and verify it", []string{"tenant", "userId", "confirm"}, obj{}, session)
	add("runtime", "runtime", "Verify Ready Cube instance and exact runtime identity without mailbox access", []string{"tenant", "name", "runtimeUID"}, obj{}, session)
	add("adminSmoke", "admin-check", "Create and clean up a disposable user, organization and membership", []string{"confirm"}, obj{}, session)
	add("catalogDiscovery", "catalog", "Discover Commerce registration actions without writing", nil, obj{}, session)
	nested := func(required, extra []string) obj {
		props := obj{}
		for _, x := range append(required, extra...) {
			props[x] = obj{"type": "string"}
		}
		if props["port"] != nil {
			props["port"] = obj{"type": "integer", "minimum": 1, "maximum": 65535}
		}
		if props["apply"] != nil {
			props["apply"] = obj{"type": "boolean"}
			props["loginMethod"] = obj{"type": "string", "enum": []string{"one-time-link"}}
		}
		return obj{"type": "object", "required": required, "properties": props, "additionalProperties": false}
	}
	add("preview", "preview", "Preview volume, job, HTTPS and Cube without persisting", []string{"preview"}, obj{"preview": nested([]string{"tenant", "namespace", "name", "storageClass", "image", "service", "port"}, nil)}, session)
	add("custody", "custody", "Optional mailbox custody plan. Apply requires confirm and planHash", []string{"boot"}, obj{"confirm": obj{"type": "boolean"}, "boot": nested([]string{"organizationRef", "userId", "expectedEmail", "runtimeUID", "providerSandboxId", "idempotencyKey", "loginMethod", "apply"}, []string{"planHash"})}, obj{"runner": []string{}, "resource": []string{}, "admin": []string{}})
	data, e := json.Marshal(obj{"openapi": "3.0.3", "info": obj{"title": "BiziOps API HOT CHECK", "version": "1.0.0"}, "paths": paths, "components": obj{"securitySchemes": obj{"runner": obj{"type": "apiKey", "in": "header", "name": "X-Hotcheck-Key"}, "resource": obj{"type": "http", "scheme": "bearer"}, "admin": obj{"type": "apiKey", "in": "header", "name": "X-Admin-Token"}}}})
	if e != nil {
		panic(e)
	}
	return data
}
