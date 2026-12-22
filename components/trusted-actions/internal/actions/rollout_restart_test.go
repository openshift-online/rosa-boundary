package actions

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/openshift-online/rosa-trusted-actions/internal/backplane"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ktesting "k8s.io/client-go/testing"
)

func TestRolloutRestartRegistration(t *testing.T) {
	a, ok := CreateAction("rollout-restart").(KubeAction)
	if !ok {
		t.Fatal("missing rollout-restart kube action")
	}
	if a.UsesPodExec() {
		t.Fatal("unexpected pod exec")
	}
}

func TestRolloutRestart(t *testing.T) {
	a := &RolloutRestartAction{}
	for _, tc := range []struct{ input, resource, kind string }{{"", "deployments", "Deployment"}, {"deployments", "deployments", "Deployment"}, {"daemonsets", "daemonsets", "DaemonSet"}, {"statefulsets", "statefulsets", "StatefulSet"}} {
		t.Run(tc.kind+tc.input, func(t *testing.T) {
			target := ResourceTarget{Namespace: "example", Name: "worker", Resource: tc.input}
			wantRules := []backplane.RBACRule{{Namespace: "example", Verbs: []string{"patch"}, APIGroups: []string{"apps"}, Resources: []string{tc.resource}, ResourceNames: []string{"worker"}}}
			if got := a.RequiredRBAC(target); !reflect.DeepEqual(got, wantRules) {
				t.Fatalf("unexpected rules: %+v", got)
			}
			client := newFakeClient(newClientOject("apps/v1", tc.kind, "example", "worker"))
			out, err := a.Execute(t.Context(), KubeClients{Dynamic: client}, KubeActionRequest{Target: target, Params: map[string]string{"patch": "ignored"}})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.Message, "rta action run get --cluster <same-cluster> -l <audit-reference> --param group=apps --param version=v1 --param resource="+tc.resource+" --param namespace=example --param name=worker") || len(out.Resources) != 0 {
				t.Fatalf("unexpected result: %+v", out)
			}
			calls := client.Actions()
			if len(calls) != 1 {
				t.Fatalf("expected one patch, got %d calls", len(calls))
			}
			p, ok := calls[0].(ktesting.PatchAction)
			if !ok {
				t.Fatal("expected patch action")
			}
			want := schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: tc.resource}
			if p.GetPatchType() != types.MergePatchType || p.GetNamespace() != "example" || p.GetName() != "worker" || p.GetResource() != want {
				t.Fatalf("wrong patch target: %+v", p)
			}
			var body map[string]map[string]map[string]map[string]map[string]string
			if err := json.Unmarshal(p.GetPatch(), &body); err != nil {
				t.Fatal(err)
			}
			if _, err := time.Parse(time.RFC3339Nano, body["spec"]["template"]["metadata"]["annotations"]["kubectl.kubernetes.io/restartedAt"]); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRolloutRestartRejectsInvalidTargets(t *testing.T) {
	a := &RolloutRestartAction{}
	for _, target := range []ResourceTarget{{Name: "app"}, {Namespace: "example"}, {Namespace: "example", Name: "*"}, {Namespace: "*", Name: "app"}, {Namespace: "example", Name: "app", Resource: "pods"}, {Namespace: "example", Name: "app", ClusterScoped: true}} {
		if len(a.RequiredRBAC(target)) != 0 {
			t.Fatalf("rules for invalid target %+v", target)
		}
		if _, err := a.Execute(t.Context(), KubeClients{}, KubeActionRequest{Target: target}); err == nil {
			t.Fatalf("accepted invalid target %+v", target)
		}
	}
	if _, err := a.Execute(t.Context(), KubeClients{Dynamic: newFakeClient()}, KubeActionRequest{Target: ResourceTarget{Name: "absent", Namespace: "example"}}); err == nil {
		t.Fatal("expected missing workload error")
	}
}
