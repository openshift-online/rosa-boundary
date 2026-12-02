package main

import (
	"context"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
)

// awsConfig loads the default SDK config. Inside Lambda this resolves to the
// function's execution role credentials and the Lambda-provided region.
// The variable indirection exists so tests can point the SDK at an endpoint
// override (LocalStack) without changing production behavior.
var awsConfig = func() aws.Config {
	cfg, err := config.LoadDefaultConfig(context.Background())
	if err != nil {
		panic("loading AWS SDK config: " + err.Error())
	}
	return cfg
}
