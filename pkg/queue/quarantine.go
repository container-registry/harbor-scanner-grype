package queue

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/redis/go-redis/v9"
)

// quarantineScript moves a delivery that no worker can process out of the
// stream, so that an operator can inspect it. The keys are the stream and the
// quarantine hash, the arguments the consumer group, the delivery and its
// record. A failed write of the record leaves the delivery in the stream, and
// the delivery ID as hash field prevents a second copy.
var quarantineScript = redis.NewScript(`
	if redis.call('XLEN', KEYS[1]) == 0 then return 0 end
	local entry = redis.call('XRANGE', KEYS[1], ARGV[2], ARGV[2], 'COUNT', 1)
	if #entry == 0 then return 0 end
	redis.call('HSET', KEYS[2], ARGV[2], ARGV[3])
	redis.call('XACK', KEYS[1], ARGV[1], ARGV[2])
	redis.call('XDEL', KEYS[1], ARGV[2])
	return 1`)

// quarantinedDelivery is the record of a delivery in the quarantine hash.
type quarantinedDelivery struct {
	Reason string         `json:"reason"`
	Fields map[string]any `json:"fields"`
}

func (c *consumer) quarantine(ctx context.Context, msg redis.XMessage, reason string) error {
	record, err := json.Marshal(quarantinedDelivery{Reason: reason, Fields: msg.Values})
	if err != nil {
		return fmt.Errorf("encoding quarantine record: %w", err)
	}
	moved, err := quarantineScript.Run(ctx, c.rdb,
		[]string{c.stream, c.stream + ":quarantine"}, workerGroup, msg.ID, record).Int()
	if err != nil {
		return fmt.Errorf("quarantining delivery: %w", err)
	}
	if moved == 1 {
		slog.Error("Quarantined scan delivery", slog.String("delivery", msg.ID), slog.String("reason", reason))
	}
	return nil
}
