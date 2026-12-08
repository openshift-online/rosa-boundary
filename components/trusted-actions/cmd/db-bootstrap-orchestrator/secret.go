package main

import "github.com/aws/aws-sdk-go-v2/service/secretsmanager"

// newSecretFetcher returns the real Secrets Manager client, configured from
// the Lambda runtime environment (region, credentials). Tests construct
// their own fake instead.
func newSecretFetcher() secretFetcher {
	return secretsmanager.NewFromConfig(awsConfig())
}
