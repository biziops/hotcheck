package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/biziops/hotcheck/native"
)

//go:embed job.json
var jobTemplate []byte

func probeJob(ctx context.Context, call native.MCPCall, in request) (obj, error) {
	if in.Tenant == "admin" || !nameRE.MatchString(in.Tenant) || !nameRE.MatchString(in.Namespace) {
		return nil, bad
	}
	caps, err := call(ctx, "tenant_self_service_capabilities", obj{})
	if err != nil || caps["tenantRef"] != in.Tenant {
		return nil, errors.New("wrong tenant")
	}
	var nonce [10]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, errors.New("job ID unavailable")
	}
	name := "hc-public-" + hex.EncodeToString(nonce[:])
	var job obj
	if json.Unmarshal(jobTemplate, &job) != nil {
		return nil, errors.New("job template unavailable")
	}
	job["metadata"].(obj)["name"] = name
	receipt := obj{"name": name, "namespace": in.Namespace}
	for _, apply := range []bool{false, true} {
		if apply && !in.Confirm {
			return obj{"preview": true, "applied": false}, nil
		}
		r, e := call(ctx, "tenant_kubernetes_apply", obj{"namespace": in.Namespace, "object": job, "apply": apply})
		o, _ := r["object"].(obj)
		m, _ := o["metadata"].(obj)
		if e != nil || r["tenantRef"] != in.Tenant || r["namespace"] != in.Namespace || r["applied"] != apply || m["name"] != name || o["kind"] != "Job" || !matchesSpec(o, job) {
			return receipt, errors.New("job request unverified; reconcile by name")
		}
		if apply {
			result, _ := r["result"].(obj)
			if result["exit_code"] != float64(0) {
				return receipt, errors.New("job apply unverified")
			}
		}
	}
	var uid string
	for {
		select {
		case <-ctx.Done():
			return receipt, errors.New("job deadline")
		case <-time.After(3 * time.Second):
		}
		r, e := call(ctx, "tenant_kubernetes_get", obj{"namespace": in.Namespace, "kind": "Job", "name": name})
		if e != nil {
			return receipt, errors.New("job readback unavailable")
		}
		id, done, err := checkJob(in, name, job, r)
		if err != nil {
			return receipt, err
		}
		if uid != "" && uid != id {
			return receipt, errors.New("job identity changed")
		}
		uid = id
		if done {
			receipt["verified"] = true
			receipt["ttlSecondsAfterFinished"] = 180
			return receipt, nil
		}
	}
}

func checkJob(in request, name string, job, r obj) (string, bool, error) {
	invalid := errors.New("job ownership or execution unverified")
	raw, _ := r["stdout"].(string)
	var d struct {
		Kind     string
		Metadata struct {
			Name, Namespace, UID string
			Labels               map[string]string
		}
		Spec struct {
			TTL      int `json:"ttlSecondsAfterFinished"`
			Template struct {
				Spec struct {
					Automount  *bool `json:"automountServiceAccountToken"`
					Containers []obj
				}
			}
		}
		Status struct {
			Succeeded, Failed int
			Conditions        []struct{ Type, Status string }
		}
	}
	if r["tenantRef"] != in.Tenant || r["namespace"] != in.Namespace || r["exit_code"] != float64(0) || r["truncated"] != false || json.Unmarshal([]byte(raw), &d) != nil {
		return "", false, invalid
	}
	meta, pod := d.Metadata, d.Spec.Template.Spec
	if d.Kind != "Job" || meta.Name != name || meta.Namespace != in.Namespace || meta.UID == "" || meta.Labels["tenancy.re8ch.com/tenant"] != in.Tenant || d.Spec.TTL != 180 || pod.Automount == nil || *pod.Automount || len(pod.Containers) != 1 {
		return "", false, invalid
	}
	expected := job["spec"].(obj)["template"].(obj)["spec"].(obj)["containers"].([]any)[0].(obj)
	if pod.Containers[0]["image"] != expected["image"] || !reflect.DeepEqual(pod.Containers[0]["command"], expected["command"]) || d.Status.Failed > 0 {
		return "", false, invalid
	}
	done := false
	for _, cond := range d.Status.Conditions {
		if cond.Status == "True" && cond.Type == "Failed" {
			return "", false, invalid
		}
		if cond.Status == "True" && cond.Type == "Complete" && d.Status.Succeeded == 1 {
			done = true
		}
	}
	return meta.UID, done, nil
}

// Tenant control injects metering labels into the pod template.
func matchesSpec(actual, expected obj) bool {
	a, _ := actual["spec"].(obj)
	t, _ := a["template"].(obj)
	copySpec := obj{}
	for k, v := range a {
		copySpec[k] = v
	}
	template := obj{}
	for k, v := range t {
		if k != "metadata" {
			template[k] = v
		}
	}
	copySpec["template"] = template
	return reflect.DeepEqual(copySpec, expected["spec"])
}
