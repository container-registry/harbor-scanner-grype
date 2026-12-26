package queue

import (
	"time"

	"github.com/redis/go-redis/v9"
)

const workerGroup = "scanner"

// consumer processes one delivery at a time.
type consumer struct {
	stream, name  string
	rdb           *redis.Client
	leaseDuration time.Duration
}
