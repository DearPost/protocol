//go:build !race

package kt

// underRace tells long simulations to run fewer rounds: the race detector
// makes them many times slower and finds nothing more in more rounds.
const underRace = false
