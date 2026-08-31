package config

import "time"

const BytesPerKB = 1024.0

func DurationToMs(d time.Duration) float64 {
	return float64(d.Nanoseconds()) / float64(time.Millisecond)
}

func BytesToKB(v uint64) float64 {
	return float64(v) / BytesPerKB
}
