package queue

import (
	"encoding/json"
	"testing"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testQuarantine = testStream + ":quarantine"

func TestQuarantine(t *testing.T) {
	logs := captureLogs(t)
	q := newTestQueue(t)
	c := q.consumer()
	fields := map[string]any{"job": "broken", "unknown": "kept"}
	require.NoError(t, q.rdb.XAdd(t.Context(), &redis.XAddArgs{Stream: testStream, Values: fields}).Err())
	msg := q.receive(t, c)

	// A failed write of the record keeps the delivery.
	require.NoError(t, q.backend.Set(testQuarantine, "not a hash"))
	require.ErrorContains(t, c.quarantine(t.Context(), msg, "test"), "WRONGTYPE")
	q.requirePending(t, 1)
	q.backend.Del(testQuarantine)

	require.NoError(t, c.quarantine(t.Context(), msg, "test"))
	q.requirePending(t, 0)
	require.NoError(t, c.quarantine(t.Context(), msg, "second call"))

	var record quarantinedDelivery
	require.NoError(t, json.Unmarshal([]byte(q.backend.HGet(testQuarantine, msg.ID)), &record))
	assert.Equal(t, quarantinedDelivery{Reason: "test", Fields: fields}, record)
	assert.Contains(t, logs.String(), "reason=test")
	assert.NotContains(t, logs.String(), "broken", "the payload is not logged")
}
