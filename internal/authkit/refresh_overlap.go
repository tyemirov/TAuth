package authkit

import "time"

// refreshOverlapWindow is the time after a rotation in which the previous refresh token stays usable.
const refreshOverlapWindow = 10 * time.Second

// insideRefreshOverlap reports whether a rotation happened less than refreshOverlapWindow ago.
func insideRefreshOverlap(rotatedAtUnix, nowUnix int64) bool {
	return rotatedAtUnix != 0 && nowUnix-rotatedAtUnix < int64(refreshOverlapWindow/time.Second)
}
