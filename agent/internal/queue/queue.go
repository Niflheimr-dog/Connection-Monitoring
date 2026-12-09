package queue

import (
	"context"
	"log"
	"sync/atomic"
	"time"

	"net-monitor-agent/internal/exporter"
)

const (
	batchSize     = 100
	flushInterval = 500 * time.Millisecond
	retryDelay    = time.Second
	maxRetries    = 3
)

type Queue struct {
	events   chan exporter.Event
	exporter *exporter.Exporter

	dropped atomic.Uint64
	failed  atomic.Uint64
	sent    atomic.Uint64
}

func New(client *exporter.Exporter, capacity int) *Queue {
	return &Queue{
		events:   make(chan exporter.Event, capacity),
		exporter: client,
	}
}

// Push never blocks the eBPF reader.
func (q *Queue) Push(event exporter.Event) bool {
	select {
	case q.events <- event:
		return true
	default:
		q.dropped.Add(1)
		return false
	}
}

func (q *Queue) Dropped() uint64 {
	return q.dropped.Load()
}

func (q *Queue) Failed() uint64 {
	return q.failed.Load()
}

func (q *Queue) Sent() uint64 {
	return q.sent.Load()
}

func (q *Queue) sendBatch(ctx context.Context, batch []exporter.Event) {
	if len(batch) == 0 {
		return
	}

	for attempt := 1; attempt <= maxRetries; attempt++ {
		err := q.exporter.SendBatch(ctx, batch)

		if err == nil {
			q.sent.Add(uint64(len(batch)))
			return
		}

		log.Printf(
			"[OTLP] attempt %d/%d failed: %v",
			attempt, maxRetries, err,
		)

		if attempt == maxRetries {
			break
		}

		select {
		case <-time.After(retryDelay):
		case <-ctx.Done():
			q.failed.Add(uint64(len(batch)))
			return
		}
	}

	q.failed.Add(uint64(len(batch)))

	log.Printf(
		"[OTLP] permanently failed to send %d events",
		len(batch),
	)
}

func (q *Queue) Run(ctx context.Context) {
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	batch := make([]exporter.Event, 0, batchSize)

	flush := func(sendCtx context.Context) {
		if len(batch) == 0 {
			return
		}

		q.sendBatch(sendCtx, batch)
		batch = batch[:0]
	}

	for {
		select {
		case event := <-q.events:
			batch = append(batch, event)

			if len(batch) >= batchSize {
				flush(ctx)
			}

		case <-ticker.C:
			flush(ctx)

		case <-ctx.Done():
			log.Println("[QUEUE] shutting down, draining buffered events")

			shutdownCtx, cancel := context.WithTimeout(
				context.Background(),
				10*time.Second,
			)

			// Flush the current batch.
			flush(shutdownCtx)

			// Drain events already accepted into the channel.
			for {
				select {
				case event := <-q.events:
					batch = append(batch, event)

					if len(batch) >= batchSize {
						flush(shutdownCtx)
					}

				default:
					flush(shutdownCtx)
					cancel()

					log.Printf(
						"[QUEUE] stopped: sent=%d dropped=%d failed=%d",
						q.Sent(),
						q.Dropped(),
						q.Failed(),
					)
					return
				}
			}
		}
	}
}
