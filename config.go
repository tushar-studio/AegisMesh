package main

import "time"

// ============================================================================
// GLOBAL OPERATIONAL CONFIGURATIONS & BOUNDARIES
// ============================================================================

// Operational Threshold Metrics
const (
	RequestWindowTime  = 2 * time.Second  // Time window to track volumetric density of inbound spikes
	MaxRequestCount    = 5                // Maximum allowed requests inside the window before triggering a strike
	SlidingWindowReset = 24 * time.Minute // Time till an IP's strike logs are fully cleared (Self-Healing)
	RefillInterval     = 5 * time.Second  // Token bucket recovery step duration
)

// Strike Penalty Matrix
const (
	Strike1Duration = 10 * time.Second // Cooldown duration for the first threshold violation
	Strike2Duration = 1 * time.Minute  // Escalated block duration for the second threshold violation
	Strike3Duration = 24 * time.Minute // Absolute Outer Perimeter Hard Lockdown for the final strike
)

// 🔑 CLIENT ENTITLEMENT CATALOG SYSTEM (Granular Security Access Tiers)
var validAPIKeys = map[string]int{
	"super-secret-aegis-token": 3, // Capacity tier metrics allocated for Standard client blocks
	"aegis-premium-client-001": 5, // Capacity tier metrics allocated for Premium enterprise lines
	"aegis-free-client-002":    2, // Capacity tier metrics allocated for Restricted public accounts
}
