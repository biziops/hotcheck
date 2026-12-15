package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/biziops/hotcheck/native"
	"regexp"
)

type obj = map[string]any

var nameRE = regexp.MustCompile("^[a-z][a-z0-9-]{0,60}[a-z0-9]$")
var imageRE = regexp.MustCompile("^[a-zA-Z0-9._:/-]+@sha256:[a-f0-9]{64}$")

type Preview struct {
	Tenant, Namespace, Name, StorageClass, Image, Service string
	Port                                                  int
}

func preview(ctx context.Context, call native.MCPCall, p Preview) (obj, error) {
	if !nameRE.MatchString(p.Tenant) || !nameRE.MatchString(p.Namespace) || !nameRE.MatchString(p.Name) || !nameRE.MatchString(p.Service) || p.Port < 1 || p.Port > 65535 || p.StorageClass == "" || !imageRE.MatchString(p.Image) {
		return nil, errors.New("invalid preview inputs")
	}
	caps, e := call(ctx, "tenant_self_service_capabilities", obj{})
	if e != nil || caps["tenantRef"] != p.Tenant {
		return nil, errors.New("tenant context mismatch")
	}
	ready := false
	ns, _ := caps["readyNamespaces"].([]any)
	for _, v := range ns {
		if v == p.Namespace {
			ready = true
		}
	}
	if !ready {
		return nil, errors.New("namespace not ready")
	}
	result := obj{}
	grants, _ := caps["capabilities"].([]any)
	for _, g := range grants {
		row, _ := g.(obj)
		key, _ := row["id"].(string)
		if key == "workload" || key == "storage" || key == "exposure" {
			result[key] = row["canWrite"] == true
		}
	}
	if result["workload"] != true || result["storage"] != true || result["exposure"] != true {
		return result, errors.New("incomplete grants")
	}
	meta := obj{"name": p.Name}
	volume := obj{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": meta, "spec": obj{"storageClassName": p.StorageClass, "accessModes": []string{"ReadWriteOnce"}, "resources": obj{"requests": obj{"storage": "1Gi"}}}}
	container := obj{"name": "probe", "image": p.Image, "command": []string{"/bin/true"}, "resources": obj{"requests": obj{"cpu": "10m", "memory": "32Mi"}, "limits": obj{"cpu": "100m", "memory": "64Mi"}}}
	job := obj{"apiVersion": "batch/v1", "kind": "Job", "metadata": meta, "spec": obj{"backoffLimit": 0, "template": obj{"spec": obj{"restartPolicy": "Never", "containers": []obj{container}}}}}
	for _, v := range []obj{volume, job} {
		reply, err := call(ctx, "tenant_kubernetes_apply", obj{"namespace": p.Namespace, "object": v, "apply": false})
		o, _ := reply["object"].(obj)
		m, _ := o["metadata"].(obj)
		if err != nil || reply["applied"] != false || reply["tenantRef"] != p.Tenant || reply["namespace"] != p.Namespace || o["kind"] != v["kind"] || m["name"] != p.Name {
			return result, fmt.Errorf("%s preview failed", v["kind"])
		}
		result[v["kind"].(string)+"Preview"] = true
	}
	edge, e := call(ctx, "tenant_exposure_create", obj{"namespace": p.Namespace, "name": p.Name, "service": p.Service, "port": p.Port, "path": "/", "healthPath": "/healthz", "apply": false})
	route, _ := edge["object"].(obj)
	if e != nil || edge["tenantRef"] != p.Tenant || edge["namespace"] != p.Namespace || edge["name"] != p.Name || edge["applied"] != false || route["kind"] != "HTTPRoute" {
		return result, errors.New("HTTPS preview failed")
	}
	result["exposurePreview"] = true
	spec := obj{"serviceClass": "sandbox.runtime.v1", "plan": "artifact-retained", "parameters": obj{"cpu": 2, "memory": 4096, "storageGiB": 10, "imageDigest": p.Image, "networkClass": "restricted", "retentionClass": "checkpoint", "ttlSeconds": 86400}}
	plan, e := call(ctx, "service_instance_plan", obj{"name": p.Name, "spec": spec})
	hash, _ := plan["requestHash"].(string)
	if e != nil || plan["tenantRef"] != p.Tenant || plan["resourceRef"] != "service://"+p.Tenant+"/"+p.Name || plan["decision"] != "preview" || hash == "" || plan["credentialMaterialReturned"] != false {
		return result, errors.New("Cube preview failed")
	}
	result["cubePreview"] = true
	result["applied"] = false
	return result, nil
}

func runtimeCheck(ctx context.Context, call native.MCPCall, in request) (obj, error) {
	if !nameRE.MatchString(in.Name) || !nameRE.MatchString(in.Tenant) || in.RuntimeUID == "" {
		return nil, bad
	}
	d, err := call(ctx, "service_instance_list", obj{})
	if err != nil || d["tenantRef"] != in.Tenant {
		return nil, errors.New("service list context mismatch")
	}
	rows, _ := d["instances"].([]any)
	hits := 0
	for _, v := range rows {
		row, _ := v.(obj)
		meta, _ := row["metadata"].(obj)
		if meta["name"] != in.Name && meta["uid"] != in.RuntimeUID {
			continue
		}
		labels, _ := meta["labels"].(obj)
		spec, _ := row["spec"].(obj)
		status, _ := row["status"].(obj)
		a, _ := status["access"].(obj)
		provider, _ := a["providerSandboxId"].(string)
		if meta["name"] != in.Name || meta["uid"] != in.RuntimeUID || labels["tenancy.re8ch.com/tenant"] != in.Tenant || spec["tenantRef"] != in.Tenant || spec["serviceClass"] != "sandbox.runtime.v1" || spec["lifecycle"] != "Requested" || status["phase"] != "Ready" || a["providerState"] != "running" || provider == "" || row["fulfillmentState"] == "legacy-intent-only" || row["provisioned"] == false {
			return nil, errors.New("runtime mismatch or not ready")
		}
		hits++
	}
	if hits != 1 {
		return nil, errors.New("runtime missing or ambiguous")
	}
	return obj{"ready": true, "running": true}, nil
}
