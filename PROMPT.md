# VMDetect

Maintain this offline Windows virtualization inventory utility. cmd/vmdetect parses CLI options and emits a human-readable table or versioned JSON. detection.Collect uses a time-bounded Windows CIM query for manufacturer, model, and HypervisorPresent. detection.Evaluate compares those values to embedded vendor labels and produces shareable evidence rows without including raw machine identifiers.

Treat missing inventory as unavailable and make the limits of heuristic results clear. Keep collection read-only and offline. Test with synthetic systems and validate the portable Windows binary on Windows.
