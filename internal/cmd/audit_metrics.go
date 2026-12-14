package cmd

import (
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cw "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/spf13/cobra"
)

func auditMetricQueries(deployment, namespace string, period int32) []cw.MetricDataQuery {
	var queries []cw.MetricDataQuery
	add := func(metric, label, stat string, dimensions ...cw.Dimension) {
		queries = append(queries, cw.MetricDataQuery{
			Id: aws.String(fmt.Sprintf("m%d", len(queries))), Label: aws.String(label), ReturnData: aws.Bool(true),
			MetricStat: &cw.MetricStat{Metric: &cw.Metric{Namespace: &namespace, MetricName: &metric, Dimensions: dimensions}, Stat: &stat, Period: &period},
		})
	}
	dim := func(name, value string) cw.Dimension { return cw.Dimension{Name: &name, Value: &value} }
	switch namespace {
	case "ROSABoundary":
		for _, outcome := range []string{"success", "failure", "blocked"} {
			add("TaskCreationRequests", "TaskCreationRequests/"+outcome, "Sum", dim("ECSCluster", deployment), dim("Outcome", outcome))
		}
	case "AWS/Lambda":
		for _, suffix := range []string{"reap-tasks", "reap-investigations", "create-investigation"} {
			function := deployment + "-" + suffix
			for _, metric := range []string{"Invocations", "Errors"} {
				add(metric, function+"/"+metric, "Sum", dim("FunctionName", function))
			}
		}
	case "ECS/ContainerInsights":
		for _, metric := range []string{"TaskCount", "CpuUtilized", "CpuReserved", "MemoryUtilized", "MemoryReserved"} {
			add(metric, metric, "Average", dim("ClusterName", deployment))
		}
	}
	return queries
}

func runAuditMetrics(cmd *cobra.Command, _ []string) error {
	now := time.Now()
	start, end, err := auditWindow(cmd, now)
	if err != nil {
		return err
	}
	cfg, deployment, _, err := auditConfig(cmd, false)
	if err != nil {
		return err
	}
	period := int32(60)
	if now.Sub(start) >= 63*24*time.Hour {
		period = 3600
	} else if now.Sub(start) >= 15*24*time.Hour {
		period = 300
	}
	client := cloudwatch.NewFromConfig(cfg)
	type metricSource struct {
		auditSource
		Series []cw.MetricDataResult `json:"series,omitempty"`
	}
	result := struct {
		Since   time.Time      `json:"since"`
		Until   time.Time      `json:"until"`
		Period  int32          `json:"period_seconds"`
		Sources []metricSource `json:"sources"`
	}{Since: start.UTC(), Until: end.UTC(), Period: period}
	for _, ns := range []string{"ROSABoundary", "AWS/Lambda", "ECS/ContainerInsights"} {
		source := metricSource{auditSource: auditSource{Source: ns, Status: "checked"}}
		pages := cloudwatch.NewGetMetricDataPaginator(client, &cloudwatch.GetMetricDataInput{
			StartTime: &start, EndTime: &end, MetricDataQueries: auditMetricQueries(deployment, ns, period),
		}, func(o *cloudwatch.GetMetricDataPaginatorOptions) { o.StopOnDuplicateToken = true })
		for pages.HasMorePages() {
			page, err := pages.NextPage(cmd.Context())
			if auditAccessDenied(err) {
				source = metricSource{auditSource: auditSource{Source: ns, Status: "not checked: access denied"}}
				break
			}
			if err != nil {
				return fmt.Errorf("query %s metrics: %w", ns, err)
			}
			for _, series := range page.MetricDataResults {
				if series.StatusCode == cw.StatusCodeForbidden {
					source.Status = "not checked: access denied"
				} else if series.StatusCode != cw.StatusCodeComplete && source.Status == "checked" {
					source.Status = "incomplete"
				}
				source.Count += len(series.Values)
				source.Series = append(source.Series, series)
			}
		}
		result.Sources = append(result.Sources, source)
	}
	return auditOutput(cmd, result, func() error {
		for _, source := range result.Sources {
			var report strings.Builder
			fmt.Fprintf(&report, "%s: %s (%d datapoints)\n", source.Source, source.Status, source.Count)
			for _, series := range source.Series {
				fmt.Fprintf(&report, "  %s: %s (%d datapoints)", aws.ToString(series.Label), series.StatusCode, len(series.Values))
				if len(series.Values) > 0 && len(series.Timestamps) > 0 {
					fmt.Fprintf(&report, "; latest %g at %s", series.Values[0], series.Timestamps[0].UTC().Format(time.RFC3339))
				}
				report.WriteByte('\n')
			}
			if _, err := fmt.Fprint(cmd.OutOrStdout(), report.String()); err != nil {
				return err
			}
		}
		return nil
	})
}
