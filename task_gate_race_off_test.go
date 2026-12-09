//go:build !race

package logrus_test

// taskGateRaceBuild reports whether the test binary was built with the race
// detector. Race instrumentation inflates timing measurements, so the
// latency budget is only enforced in non-race runs; correctness and inversion
// gates are enforced in both.
const taskGateRaceBuild = false
