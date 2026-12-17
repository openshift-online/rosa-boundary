package actions

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/openshift-online/rosa-trusted-actions/internal/awsapi"
)

// ec2Filters converts the caller's "filters" param into the SDK's filter type.
// Every EC2 describe accepts the same filter shape, so the conversion happens
// once here instead of in each read.
func ec2Filters(params map[string]string) ([]ec2types.Filter, error) {
	parsed, err := parseAWSFilters(params["filters"])
	if err != nil {
		return nil, err
	}
	if len(parsed) == 0 {
		return nil, nil
	}

	filters := make([]ec2types.Filter, 0, len(parsed))
	for _, filter := range parsed {
		filters = append(filters, ec2types.Filter{
			Name:   aws.String(filter.Name),
			Values: filter.Values,
		})
	}
	return filters, nil
}

// ec2Input returns the target ID list (nil when listing) and the parsed
// filters every EC2 describe accepts.
func ec2Input(req AWSActionRequest) ([]string, []ec2types.Filter, error) {
	filters, err := ec2Filters(req.Params)
	if req.Target.ID == "" {
		return nil, filters, err
	}
	return []string{req.Target.ID}, filters, err
}

func ec2Failure(what string, req AWSActionRequest) string {
	return fmt.Sprintf("failed to describe EC2 %s in %s", what, req.Target.Region)
}

// describeEC2Instances reads EC2 instances. DescribeInstances groups instances
// under reservations, which is an artefact of how they were launched rather
// than something an SRE is asking about, so the reservations are flattened
// away and the instances returned directly.
func describeEC2Instances(ctx context.Context, clients awsapi.Clients, req AWSActionRequest) ([]map[string]interface{}, error) {
	ids, filters, err := ec2Input(req)
	if err != nil {
		return nil, err
	}
	pager := ec2.NewDescribeInstancesPaginator(clients.EC2, &ec2.DescribeInstancesInput{InstanceIds: ids, Filters: filters})
	return pagedAWSResources(ctx, pager, func(page *ec2.DescribeInstancesOutput) []ec2types.Instance {
		var instances []ec2types.Instance
		for _, reservation := range page.Reservations {
			instances = append(instances, reservation.Instances...)
		}
		return instances
	}, ec2Failure("instances", req))
}

// describeEC2SecurityGroups reads security groups.
func describeEC2SecurityGroups(ctx context.Context, clients awsapi.Clients, req AWSActionRequest) ([]map[string]interface{}, error) {
	ids, filters, err := ec2Input(req)
	if err != nil {
		return nil, err
	}
	pager := ec2.NewDescribeSecurityGroupsPaginator(clients.EC2, &ec2.DescribeSecurityGroupsInput{GroupIds: ids, Filters: filters})
	return pagedAWSResources(ctx, pager, func(page *ec2.DescribeSecurityGroupsOutput) []ec2types.SecurityGroup {
		return page.SecurityGroups
	}, ec2Failure("security groups", req))
}

// describeEC2Subnets reads subnets.
func describeEC2Subnets(ctx context.Context, clients awsapi.Clients, req AWSActionRequest) ([]map[string]interface{}, error) {
	ids, filters, err := ec2Input(req)
	if err != nil {
		return nil, err
	}
	pager := ec2.NewDescribeSubnetsPaginator(clients.EC2, &ec2.DescribeSubnetsInput{SubnetIds: ids, Filters: filters})
	return pagedAWSResources(ctx, pager, func(page *ec2.DescribeSubnetsOutput) []ec2types.Subnet {
		return page.Subnets
	}, ec2Failure("subnets", req))
}

// describeEC2RouteTables reads route tables.
func describeEC2RouteTables(ctx context.Context, clients awsapi.Clients, req AWSActionRequest) ([]map[string]interface{}, error) {
	ids, filters, err := ec2Input(req)
	if err != nil {
		return nil, err
	}
	pager := ec2.NewDescribeRouteTablesPaginator(clients.EC2, &ec2.DescribeRouteTablesInput{RouteTableIds: ids, Filters: filters})
	return pagedAWSResources(ctx, pager, func(page *ec2.DescribeRouteTablesOutput) []ec2types.RouteTable {
		return page.RouteTables
	}, ec2Failure("route tables", req))
}

// describeEC2Vpcs reads VPCs.
func describeEC2Vpcs(ctx context.Context, clients awsapi.Clients, req AWSActionRequest) ([]map[string]interface{}, error) {
	ids, filters, err := ec2Input(req)
	if err != nil {
		return nil, err
	}
	pager := ec2.NewDescribeVpcsPaginator(clients.EC2, &ec2.DescribeVpcsInput{VpcIds: ids, Filters: filters})
	return pagedAWSResources(ctx, pager, func(page *ec2.DescribeVpcsOutput) []ec2types.Vpc {
		return page.Vpcs
	}, ec2Failure("VPCs", req))
}

// describeEC2DhcpOptions reads DHCP option sets, which is where a VPC's DNS
// server configuration lives.
func describeEC2DhcpOptions(ctx context.Context, clients awsapi.Clients, req AWSActionRequest) ([]map[string]interface{}, error) {
	ids, filters, err := ec2Input(req)
	if err != nil {
		return nil, err
	}
	pager := ec2.NewDescribeDhcpOptionsPaginator(clients.EC2, &ec2.DescribeDhcpOptionsInput{DhcpOptionsIds: ids, Filters: filters})
	return pagedAWSResources(ctx, pager, func(page *ec2.DescribeDhcpOptionsOutput) []ec2types.DhcpOptions {
		return page.DhcpOptions
	}, ec2Failure("DHCP options", req))
}
