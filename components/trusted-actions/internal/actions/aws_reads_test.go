package actions

import (
	"context"
	"fmt"
	"testing"

	"github.com/openshift-online/rosa-trusted-actions/internal/awsapi"
)

type awsRead func(context.Context, awsapi.Clients, AWSActionRequest) ([]map[string]interface{}, error)

func awsReadRequest(region, resource, id string) AWSActionRequest {
	return AWSActionRequest{Target: AWSTarget{Region: region, Resource: resource, ID: id}}
}

// A failed read must say what it was reading and where.
func TestAWSReads_APIError(t *testing.T) {
	accessDenied := fmt.Errorf("AccessDenied")
	tests := []struct {
		name    string
		read    awsRead
		clients awsapi.Clients
		req     AWSActionRequest
		want    string
	}{
		{"load-balancers", describeLoadBalancers, awsapi.Clients{ELBv2: &fakeELBv2API{err: accessDenied}},
			awsReadRequest("eu-west-1", "load-balancers", ""),
			"failed to describe load balancers in eu-west-1: AccessDenied"},
		{"load-balancers-classic", describeClassicLoadBalancers, awsapi.Clients{ELB: &fakeELBAPI{err: accessDenied}},
			awsReadRequest("eu-west-1", "load-balancers-classic", ""),
			"failed to describe classic load balancers in eu-west-1: AccessDenied"},
		{"target-groups", describeTargetGroups, awsapi.Clients{ELBv2: &fakeELBv2API{err: accessDenied}},
			awsReadRequest("eu-west-1", "target-groups", ""),
			"failed to describe target groups in eu-west-1: AccessDenied"},
		// The failure has to name the target group as well as the region: the
		// caller asked about one specific group, and "in eu-west-1" alone would
		// not say which.
		{"target-health", describeTargetHealth, awsapi.Clients{ELBv2: &fakeELBv2API{err: fmt.Errorf("TargetGroupNotFound")}},
			awsReadRequest("eu-west-1", "target-health", "tg-1"),
			"failed to describe target health for tg-1 in eu-west-1: TargetGroupNotFound"},
		// Hosted zones are global, so the error deliberately does not name a
		// region — saying "in us-east-1" would suggest another region might
		// answer differently.
		{"route53-hosted-zones", describeHostedZones, awsapi.Clients{Route53: &fakeRoute53API{err: accessDenied}},
			awsReadRequest("eu-west-1", "route53-hosted-zones", ""),
			"failed to list Route 53 hosted zones: AccessDenied"},
		{"route53-record-sets", describeRecordSets, awsapi.Clients{Route53: &fakeRoute53API{err: fmt.Errorf("NoSuchHostedZone")}},
			awsReadRequest("eu-west-1", "route53-record-sets", "Z1"),
			"failed to list Route 53 record sets in zone Z1: NoSuchHostedZone"},
		{"cloudtrail-events", lookupCloudTrailEvents, awsapi.Clients{CloudTrail: &fakeCloudTrailAPI{err: accessDenied}},
			awsReadRequest("eu-west-1", "cloudtrail-events", ""),
			"failed to look up CloudTrail events in eu-west-1: AccessDenied"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.read(context.Background(), tc.clients, tc.req)
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if got := err.Error(); got != tc.want {
				t.Errorf("expected %q, got %q", tc.want, got)
			}
		})
	}
}

// An empty answer is an empty slice, not nil, so it serializes as [].
func TestAWSReads_Empty(t *testing.T) {
	tests := []struct {
		name    string
		read    awsRead
		clients awsapi.Clients
		req     AWSActionRequest
	}{
		{"load-balancers", describeLoadBalancers, awsapi.Clients{ELBv2: &fakeELBv2API{}}, awsReadRequest("us-east-1", "load-balancers", "")},
		{"target-health", describeTargetHealth, awsapi.Clients{ELBv2: &fakeELBv2API{}}, awsReadRequest("us-east-1", "target-health", "tg")},
		{"route53-hosted-zones", describeHostedZones, awsapi.Clients{Route53: &fakeRoute53API{}}, awsReadRequest("us-east-1", "route53-hosted-zones", "")},
		{"route53-record-sets", describeRecordSets, awsapi.Clients{Route53: &fakeRoute53API{}}, awsReadRequest("us-east-1", "route53-record-sets", "Z1")},
		{"cloudtrail-events", lookupCloudTrailEvents, awsapi.Clients{CloudTrail: &fakeCloudTrailAPI{}}, cloudTrailRequest(nil)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resources, err := tc.read(context.Background(), tc.clients, tc.req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if resources == nil {
				t.Fatal("expected an empty slice, got nil")
			}
			if len(resources) != 0 {
				t.Errorf("expected no resources, got %d", len(resources))
			}
		})
	}
}
