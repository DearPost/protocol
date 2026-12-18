package kt

import "github.com/DearPost/protocol/go/dearpost"

// toAsk returns the witnesses the verifier would ask now.
func toAsk(v *Verifier, address string, counted bool) []string {
	_, ws := v.WitnessesToAsk(address, counted)
	return ws
}

// witnessSaid hands the verifier the report of a witness it asked.
func witnessSaid(v *Verifier, address, witness string, rep dearpost.KTWitnessReport) error {
	return v.CheckWitnessReport(address, witness, rep)
}
