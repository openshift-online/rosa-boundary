package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	dynamodbtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// The single-run lock: a DynamoDB item whose absence means "no bootstrap in
// progress". acquire uses a conditional put, so two concurrent invocations
// (a retried apply, an interrupted apply's successor) cannot both win; the
// loser fails the invocation and therefore the apply, instead of silently
// running overlapping bootstraps.
//
// The lock is keyed by cluster, so per-region deployments never contend with
// each other. The item's attributes identify the holder for the operator
// recovery path (see README.md in this directory).
//
// release deletes the item. Release runs only when the invocation's outcome
// is confirmed inside the function:
//   - on success, and
//   - on a bootstrap failure the function itself observed (a SQL or
//     connection error) — the SQL is idempotent, so a re-run is safe.
//
// It deliberately does NOT run when the outcome is uncertain — the
// invocation timed out mid-run, or the function died before finishing:
// the lock stays held, so the next apply fails loudly instead of running a
// second concurrent bootstrap. The operator resolves it per the README
// (check the function's logs, then delete the lock item) — the bootstrap
// SQL is idempotent, so the re-run is safe once the logs show the previous
// run either finished or never started applying SQL.

const (
	lockKeyAttribute = "cluster_name"
	lockTTLAttribute = "expires_at"
	lockTTL          = 1 * time.Hour
)

// lockHandle is the acquired lock; release is idempotent.
type lockHandle struct {
	tableName  string
	key        string
	client     *dynamodb.Client
	released   bool
}

// acquireLock conditionally puts the lock item. An existing, unexpired item
// is a hard error.
func acquireLock(ctx context.Context, req request) (*lockHandle, error) {
	client := dynamodb.NewFromConfig(awsConfig())
	table := req.LockTableName
	now := time.Now()

	_, err := client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: aws.String(table),
		Item: map[string]dynamodbtypes.AttributeValue{
			lockKeyAttribute: &dynamodbtypes.AttributeValueMemberS{Value: req.ClusterName},
			// epoch seconds — DynamoDB TTL attribute; a backstop for locks
			// whose holder died before releasing, not a correctness
			// mechanism (acquire still respects an unexpired item).
			lockTTLAttribute: &dynamodbtypes.AttributeValueMemberN{Value: fmt.Sprintf("%d", now.Add(lockTTL).Unix())},
		},
		// The single conditional: the lock must not already exist.
		ConditionExpression: aws.String("attribute_not_exists(#k)"),
		ExpressionAttributeNames: map[string]string{
			"#k": lockKeyAttribute,
		},
	})
	if err != nil {
		var cc *dynamodbtypes.ConditionalCheckFailedException
		if errors.As(err, &cc) {
			return nil, fmt.Errorf("another bootstrap run holds the lock for cluster %s (table %s)", req.ClusterName, table)
		}
		return nil, fmt.Errorf("acquiring bootstrap lock in table %s: %w", table, err)
	}
	log.Printf("acquired bootstrap lock for cluster %s", req.ClusterName)
	return &lockHandle{tableName: table, key: req.ClusterName, client: client}, nil
}

// release deletes the lock item. Best effort on the error paths: if the
// delete fails the item expires via TTL, and the operator runbook covers
// manual deletion. Release never fails the invocation on its own.
func (l *lockHandle) release(ctx context.Context) {
	if l == nil || l.released {
		return
	}
	l.released = true
	_, err := l.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: aws.String(l.tableName),
		Key: map[string]dynamodbtypes.AttributeValue{
			lockKeyAttribute: &dynamodbtypes.AttributeValueMemberS{Value: l.key},
		},
	})
	if err != nil {
		log.Printf("WARNING: failed to release bootstrap lock for cluster %s (it will expire by TTL; see the operator runbook): %v", l.key, err)
	} else {
		log.Printf("released bootstrap lock for cluster %s", l.key)
	}
}

