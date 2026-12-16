package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/spf13/cobra"
)

const (
	testAuditTask = "0123456789abcdef0123456789abcdef"
	testAuditDate = "20260505"
	testAuditPath = testAuditDate + "/" + testAuditTask + "/attempts/11111111-2222-3333-4444-555555555555"
)

func TestAuditArtifactPaths(t *testing.T) {
	prefix := "cluster/INV-1/"
	for _, tc := range []struct {
		key, task string
		want      bool
	}{
		{prefix + testAuditPath + "/workspace/.bash_history", "", true},
		{prefix + testAuditPath + "/report.json", testAuditTask, true},
		{prefix + testAuditPath + "/workspace/", "", true},
		{prefix + testAuditPath + "/report.json", strings.Repeat("a", 32), false},
		{"_boundary-close/" + testAuditPath + "/report.json", "", false},
		{prefix + testAuditDate + "/" + testAuditTask + "/workspace/old.txt", "", false},
	} {
		path, rel := auditArtifactPath(tc.key, prefix, tc.task)
		if tc.want && (path != testAuditPath || prefix+rel != tc.key) || !tc.want && rel != "" {
			t.Errorf("auditArtifactPath(%q, %q, %q) = %q, %q", tc.key, prefix, tc.task, path, rel)
		}
	}
}

func TestAuditLogsSourceSelection(t *testing.T) {
	group, streams := auditLogStreams("rosa-boundary-stage", "sessions", testAuditTask, "ecs-execute-command-abc")
	if group != "/ecs/rosa-boundary-stage/ssm-sessions" || !reflect.DeepEqual(streams, []string{"ecs-execute-command-abc"}) {
		t.Fatalf("unexpected session scope: %q %v", group, streams)
	}
	group, streams = auditLogStreams("rosa-boundary-prod", "container", testAuditTask, "")
	if group != "/ecs/rosa-boundary-prod" || !reflect.DeepEqual(streams, []string{"rosa-boundary/rosa-boundary/" + testAuditTask, "kube-proxy/kube-proxy/" + testAuditTask}) {
		t.Fatalf("unexpected container scope: %q %v", group, streams)
	}
}

func TestAuditMetricQueries(t *testing.T) {
	const deployment = "rosa-boundary-dev"
	for namespace, want := range map[string]map[string]string{
		"ROSABoundary": {"TaskCreationRequests/success": "ECSCluster=rosa-boundary-dev,Outcome=success", "TaskCreationRequests/failure": "ECSCluster=rosa-boundary-dev,Outcome=failure", "TaskCreationRequests/blocked": "ECSCluster=rosa-boundary-dev,Outcome=blocked"},
		"AWS/Lambda": {
			deployment + "-create-investigation/Invocations": "FunctionName=" + deployment + "-create-investigation",
			deployment + "-create-investigation/Errors":      "FunctionName=" + deployment + "-create-investigation",
			deployment + "-reap-investigations/Invocations":  "FunctionName=" + deployment + "-reap-investigations",
			deployment + "-reap-investigations/Errors":       "FunctionName=" + deployment + "-reap-investigations",
			deployment + "-reap-tasks/Invocations":           "FunctionName=" + deployment + "-reap-tasks",
			deployment + "-reap-tasks/Errors":                "FunctionName=" + deployment + "-reap-tasks",
		},
		"ECS/ContainerInsights": {"TaskCount": "ClusterName=" + deployment, "CpuUtilized": "ClusterName=" + deployment, "CpuReserved": "ClusterName=" + deployment, "MemoryUtilized": "ClusterName=" + deployment, "MemoryReserved": "ClusterName=" + deployment},
	} {
		got := map[string]string{}
		for _, q := range auditMetricQueries(deployment, namespace, 300) {
			m := q.MetricStat.Metric
			if aws.ToString(m.Namespace) != namespace || aws.ToInt32(q.MetricStat.Period) != 300 || !aws.ToBool(q.ReturnData) {
				t.Fatalf("unexpected query: %+v", q)
			}
			var dimensions []string
			for _, d := range m.Dimensions {
				dimensions = append(dimensions, aws.ToString(d.Name)+"="+aws.ToString(d.Value))
			}
			got[aws.ToString(q.Label)] = strings.Join(dimensions, ",")
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s queries = %v, want %v", namespace, got, want)
		}
	}
}

func writeAuditFixture(t *testing.T, w http.ResponseWriter, format string, args ...any) {
	t.Helper()
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		t.Errorf("write AWS fixture response: %v", err)
	}
}

func auditTestAWS(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "no-config"))
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_SESSION_TOKEN", "test")
}

func TestAuditStageDiscovery(t *testing.T) {
	const account = "123456789012"
	const prefix = account + "-rosa-boundary-"
	for _, tc := range []struct {
		name, explicit, want, wantErr string
		pages                         [][]string
	}{
		{name: "unique across pages", want: "rosa-boundary-dev", pages: [][]string{{prefix + "dev-us-east-1-bedrock-invocations", prefix + "prod-us-west-2"}, {prefix + "dev-us-east-1"}}},
		{name: "multiple", wantErr: "multiple Boundary deployments", pages: [][]string{{prefix + "dev-us-east-1"}, {prefix + "stage-us-east-1"}}},
		{name: "no match", wantErr: "no Boundary audit bucket found", pages: [][]string{{prefix + "dev-us-east-1-bedrock-invocations", "999999999999-rosa-boundary-prod-us-east-1"}}},
		{name: "denied", wantErr: "not checked: access denied"},
		{name: "override", explicit: "prod", want: "rosa-boundary-prod"},
		{name: "alias override", explicit: "production", want: "rosa-boundary-prod"},
		{name: "unknown stage", explicit: "production-east", wantErr: "unsupported environment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auditTestAWS(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/xml")
				if tc.explicit != "" {
					t.Error("an explicit stage for logs or metrics must not call STS or S3")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if r.Method == http.MethodPost {
					_, _ = fmt.Fprintf(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`, account)
					return
				}
				query := r.URL.Query()
				if query.Get("prefix") != prefix || query.Get("bucket-region") != "us-east-1" {
					t.Errorf("unexpected discovery scope: %v", query)
				}
				if tc.pages == nil {
					w.WriteHeader(http.StatusForbidden)
					_, _ = fmt.Fprint(w, `<Error><Code>AccessDenied</Code></Error>`)
					return
				}
				page := 0
				if query.Get("continuation-token") == "next" {
					page++
				}
				_, _ = fmt.Fprint(w, `<ListAllMyBucketsResult><Buckets>`)
				for _, bucket := range tc.pages[page] {
					_, _ = fmt.Fprintf(w, `<Bucket><Name>%s</Name></Bucket>`, bucket)
				}
				_, _ = fmt.Fprint(w, `</Buckets>`)
				if page+1 < len(tc.pages) {
					_, _ = fmt.Fprint(w, `<ContinuationToken>next</ContinuationToken>`)
				}
				_, _ = fmt.Fprint(w, `</ListAllMyBucketsResult>`)
			})
			root := buildRootCommand()
			leaf, _, err := root.Find([]string{"audit", "metrics"})
			if err != nil {
				t.Fatal(err)
			}
			leaf.RunE = func(cmd *cobra.Command, _ []string) error {
				_, deployment, _, err := auditConfig(cmd, false)
				if deployment != tc.want {
					t.Errorf("deployment = %q, want %q", deployment, tc.want)
				}
				return err
			}
			args := []string{"audit", "metrics", "--region", "us-east-1"}
			if tc.explicit != "" {
				args = append(args, "--stage", tc.explicit)
			}
			root.SetArgs(args)
			err = root.Execute()
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "--stage")) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestAuditLogsJSONDenialAndPagination(t *testing.T) {
	pages := 0
	auditTestAWS(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		var in struct {
			LogGroupName, NextToken string
			LogStreamNames          []string
			StartTime, EndTime      int64
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in.LogStreamNames) != 1 {
			t.Errorf("unexpected request: %v, %v", in, err)
			w.WriteHeader(400)
			return
		}
		if in.StartTime != 1777939200000 || in.EndTime != 1777942800000 {
			t.Errorf("unexpected log request window: %d to %d", in.StartTime, in.EndTime)
		}
		if strings.HasPrefix(in.LogStreamNames[0], "kube-proxy/") {
			w.WriteHeader(400)
			_, _ = fmt.Fprint(w, `{"__type":"AccessDeniedException"}`)
			return
		}
		pages++
		if in.NextToken == "" {
			_, _ = fmt.Fprint(w, `{"events":[],"nextToken":"more"}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"events":[{"message":"test-private-message"}]}`)
	})
	root := buildRootCommand()
	var out bytes.Buffer
	root.SetOut(&out)
	args := []string{"audit", "logs", "--task-id", testAuditTask, "--group", "container", "--region", "us-east-1", "--stage", "dev", "--out", t.TempDir(), "--output", "json", "--since", "2026-05-05T01:00:00+01:00", "--until", "2026-05-05T02:00:00+01:00"}
	if status := executeRoot(root, args...); status != 0 {
		t.Fatalf("exit %d: %s", status, &out)
	}
	var result struct {
		Sources      []auditSource
		Since, Until string
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || len(result.Sources) != 2 {
		t.Fatalf("decode result %q: %v", &out, err)
	}
	if result.Since != "2026-05-05T00:00:00Z" || result.Until != "2026-05-05T01:00:00Z" {
		t.Fatalf("unexpected result window: %s to %s", result.Since, result.Until)
	}
	if pages != 2 || result.Sources[0].Count != 1 || result.Sources[1].Status != "not checked: access denied" || result.Sources[1].File != "" || strings.Contains(out.String(), "test-private-message") {
		t.Fatalf("unexpected sources: %+v, pages=%d", result.Sources, pages)
	}
	st, err := os.Stat(result.Sources[0].File)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("transcript must be private: %v %v", st, err)
	}
}

func TestAuditSessionsRequireCorrelation(t *testing.T) {
	var out bytes.Buffer
	root := buildRootCommand()
	root.SetOut(&out)
	if status := executeRoot(root, "audit", "logs", "--group", "sessions", "--task-id", testAuditTask, "--output", "json"); status == 0 || !strings.Contains(out.String(), `"code": "command_failed"`) || !strings.Contains(out.String(), "confirmed --session-id") {
		t.Fatalf("unexpected error contract (status %d): %s", status, &out)
	}
}
