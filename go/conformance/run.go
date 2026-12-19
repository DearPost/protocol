package conformance

import "context"

// run makes every check in order. The checks of all answers come last, so
// that they see the answers of the others.
func (r *runner) run(ctx context.Context) {
	r.discover(ctx)
	r.checkDescriptor()
	r.checkTLS(ctx)
	log := r.opt.Domain
	if r.desc != nil && r.desc.KTLog != "" {
		log = r.desc.KTLog
	}
	r.checkWitnessReports(ctx, log)
	r.checkUnsigned(ctx, getProbes)
	if r.opt.Write {
		r.checkUnsigned(ctx, postProbes)
	} else {
		r.skipPosts()
	}
	r.checkPushGateway(ctx)
	if r.opt.Write {
		r.write(ctx)
	} else {
		r.skipWrites()
	}
	r.checkTLSVersions()
	r.checkAnswers()
	r.checkErrorFormat()
}
