// Package observe samples carriers outside the write lock, filters noise,
// and commits observation and trace entries through the bio service.
package observe

// Change is one field transition between two observation snapshots.
type Change struct {
	Field  string  `json:"field"`
	Before *string `json:"before"`
	After  *string `json:"after"`
}
