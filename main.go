package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

type UserBucket struct {
	Tokens     int       `json:"tokens_left"`
	MaxTokens  int       `json:"max_tokens"`
	LastRefill time.Time `json:"last_refill_time"`
}

type IPLog struct {
	LastRequest       time.Time `json:"last_request_time"`
	RequestCount      int       `json:"request_count"`
	IsBlocked         bool      `json:"is_blocked"`
	BlockedUntil      time.Time `json:"blocked_until"`
	BanCount          int       `json:"ban_count"`
	FirstIncidentTime time.Time `json:"first_incident_time"`
}

var rateLimiterStorage = make(map[string]*UserBucket)
var ipBlockerStorage = make(map[string]*IPLog)

var mu sync.Mutex
var logFileMu sync.Mutex

func getClientIP(r *http.Request) string {
	forwardedHeaderValue := r.Header.Get("X-Forwarded-For")
	if forwardedHeaderValue != "" {
		return strings.Split(forwardedHeaderValue, ",")[0]
	}
	extractedAddressString := r.RemoteAddr
	if strings.Contains(extractedAddressString, ":") {
		extractedAddressString = strings.Split(extractedAddressString, ":")[0]
	}
	return extractedAddressString
}

func isAllowed(apiKey string) bool {
	mu.Lock()
	defer mu.Unlock()

	activeWallClockTime := time.Now()
	clientBucketInstance, bucketRecordExists := rateLimiterStorage[apiKey]

	if !bucketRecordExists {
		configuredMaxTierLimit := validAPIKeys[apiKey]
		rateLimiterStorage[apiKey] = &UserBucket{
			Tokens:     configuredMaxTierLimit,
			MaxTokens:  configuredMaxTierLimit,
			LastRefill: activeWallClockTime,
		}
		clientBucketInstance = rateLimiterStorage[apiKey]
	}

	timeDurationElapsed := activeWallClockTime.Sub(clientBucketInstance.LastRefill)
	if timeDurationElapsed >= RefillInterval {
		calculatedTokensToRefill := int(timeDurationElapsed / RefillInterval)
		if calculatedTokensToRefill > 0 {
			clientBucketInstance.Tokens = clientBucketInstance.Tokens + calculatedTokensToRefill
			if clientBucketInstance.Tokens > clientBucketInstance.MaxTokens {
				clientBucketInstance.Tokens = clientBucketInstance.MaxTokens
			}
			clientBucketInstance.LastRefill = activeWallClockTime
		}
	}

	if clientBucketInstance.Tokens > 0 {
		clientBucketInstance.Tokens--
		return true
	}
	return false
}

func securityAndRateLimitMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		extractedHostIP := getClientIP(r)
		extractedAPIKeyHeader := r.Header.Get("X-API-Key")
		formattedMetricTime := time.Now().Format("2006-01-02 15:04:05")

		mu.Lock()
		clientIPRecordInstance, hostIPRecordExists := ipBlockerStorage[extractedHostIP]
		if !hostIPRecordExists {
			ipBlockerStorage[extractedHostIP] = &IPLog{
				LastRequest:       time.Now(),
				RequestCount:      1,
				FirstIncidentTime: time.Now(),
			}
			clientIPRecordInstance = ipBlockerStorage[extractedHostIP]
		}

		if time.Since(clientIPRecordInstance.FirstIncidentTime) > SlidingWindowReset {
			fmt.Printf("[♻️ CLOUD RESET MONITOR] [%s] Host node %s remained calm or completed penalty. Clearing records.\n", formattedMetricTime, extractedHostIP)
			clientIPRecordInstance.BanCount = 0
			clientIPRecordInstance.FirstIncidentTime = time.Now()
		}

		if clientIPRecordInstance.IsBlocked {
			if time.Now().After(clientIPRecordInstance.BlockedUntil) {
				clientIPRecordInstance.IsBlocked = false
				clientIPRecordInstance.RequestCount = 1
				fmt.Printf("[🔓 POLICY CLEARANCE] [%s] Restriction expired for IP %s. Restoring normal state routing.\n", formattedMetricTime, extractedHostIP)
				logToFile("INFO", extractedHostIP, "Threat restriction window closed naturally", "")
			} else {
				mu.Unlock()
				w.WriteHeader(http.StatusForbidden)
				remainingBanDuration := time.Until(clientIPRecordInstance.BlockedUntil)

				if remainingBanDuration.Minutes() >= 1 {
					fmt.Fprintf(w, "🚫 AegisMesh Hard Lockdown: Your IP is restricted for 24 Minutes due to heavy flooding. Cooldown remaining: %.1f Minutes.", remainingBanDuration.Minutes())
				} else {
					fmt.Fprintf(w, "🚫 AegisMesh Perimeter Shield Exception: Connection dropped! Cooldown remaining: %.0f seconds.", remainingBanDuration.Seconds())
				}
				return
			}
		}

		if time.Since(clientIPRecordInstance.LastRequest) < RequestWindowTime {
			clientIPRecordInstance.RequestCount++

			if clientIPRecordInstance.RequestCount > MaxRequestCount {
				clientIPRecordInstance.IsBlocked = true
				clientIPRecordInstance.BanCount++

				var activeBanDuration time.Duration

				if clientIPRecordInstance.BanCount == 1 {
					activeBanDuration = Strike1Duration
					fmt.Printf("[🚨 SHIELD ALARM - STRIKE 1] [%s] Flood pattern verified on host: %s. Restricting for 10 seconds.\n", formattedMetricTime, extractedHostIP)
				} else if clientIPRecordInstance.BanCount == 2 {
					activeBanDuration = Strike2Duration
					fmt.Printf("[🔥 SECURITY ESCALATION - STRIKE 2] [%s] Attacker %s reached Strike 2! Upgrading penalty to 1 MINUTE.\n", formattedMetricTime, extractedHostIP)
				} else {
					activeBanDuration = Strike3Duration
					fmt.Printf("[💀 PERIMETER OUTCAST - STRIKE 3 CRITICAL] [%s] Threat node %s breached final strike boundaries! Enforcing 24-MINUTE LOCKDOWN.\n", formattedMetricTime, extractedHostIP)
				}

				clientIPRecordInstance.BlockedUntil = time.Now().Add(activeBanDuration)
				clientIPRecordInstance.LastRequest = time.Now()
				mu.Unlock()

				logToFile("CRITICAL", extractedHostIP, fmt.Sprintf("Three-Strike containment applied. Duration: %v", activeBanDuration), extractedAPIKeyHeader)
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprintf(w, "🚫 AegisMesh Perimeter Exception: Volumetric thresholds shattered. System isolated for %v.", activeBanDuration)
				return
			}
		} else {
			clientIPRecordInstance.RequestCount = 1
		}
		clientIPRecordInstance.LastRequest = time.Now()
		mu.Unlock()

		if extractedAPIKeyHeader == "" {
			fmt.Printf("[⚠️ SECURITY EXCEPTION] [%s] Inbound traffic proxy from IP %s rejected due to empty tracking variables.\n", formattedMetricTime, extractedHostIP)
			logToFile("WARN", extractedHostIP, "Inbound pipeline context dropped due to missing X-API-Key value mappings", "")
			http.Error(w, "🚫 Validation Exception: Access denied. Missing mandatory X-API-Key tracking signature.", http.StatusUnauthorized)
			return
		}

		_, cryptographicSignatureIsValid := validAPIKeys[extractedAPIKeyHeader]
		if !cryptographicSignatureIsValid {
			fmt.Printf("[❌ AUTH EXPLOIT TRACKED] [%s] Host machine IP %s tried passing unrecognized credential key: '%s'\n", formattedMetricTime, extractedHostIP, extractedAPIKeyHeader)
			logToFile("WARN", extractedHostIP, "Authentication tracking token mismatched active registry mappings", extractedAPIKeyHeader)
			http.Error(w, "🚫 Validation Exception: Access denied. Connection tracking signature dropped.", http.StatusUnauthorized)
			return
		}

		if !isAllowed(extractedAPIKeyHeader) {
			fmt.Printf("[⏳ COMPONENT METRIC THROTTLED] [%s] Verified Identity Token: %s on IP %s exhausted current bucket limits.\n", formattedMetricTime, extractedAPIKeyHeader, extractedHostIP)
			logToFile("INFO", extractedHostIP, "Client burst quota parameters exhausted inside sliding time array", extractedAPIKeyHeader)
			http.Error(w, "⚠️ Code 429: Threshold Limit Reached! Account burst allocation boundaries exhausted.", http.StatusTooManyRequests)
			return
		}

		fmt.Printf("[🟢 PIPELINE SUCCESS] [%s] Transport connection route authorized smoothly for endpoint host node: %s\n", formattedMetricTime, extractedHostIP)
		logToFile("SUCCESS", extractedHostIP, "Secure transport pipeline context dispatched straight down to primary route endpoints", extractedAPIKeyHeader)
		next(w, r)
	}
}

func dashboardHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "🛡️ Welcome to AegisMesh Secure Core Dashboard! Your communication session is actively secure.")
}

func metricsHandler(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	defer mu.Unlock()
	w.Header().Set("Content-Type", "application/json")

	masterPlatformTelemetryPayload := map[string]interface{}{
		"api_key_buckets":  rateLimiterStorage,
		"ip_security_logs": ipBlockerStorage,
	}

	jsonErr := json.NewEncoder(w).Encode(masterPlatformTelemetryPayload)
	if jsonErr != nil {
		fmt.Println("❌ TELEMETRY ENCODER ERROR: Failed serialization of memory metrics map:", jsonErr)
	}
}

func main() {
	go startColdStorageArchiver()

	serverMux := http.NewServeMux()
	serverMux.HandleFunc("/dashboard", securityAndRateLimitMiddleware(dashboardHandler))
	serverMux.HandleFunc("/metrics", metricsHandler)

	primaryServerInstance := &http.Server{
		Addr:         ":8080",
		Handler:      serverMux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	shutdownSignalChannel := make(chan os.Signal, 1)
	signal.Notify(shutdownSignalChannel, os.Interrupt, syscall.SIGTERM)

	go func() {
		fmt.Println("🛡️ AegisMesh Firewall Core Engine v6.5 (Monster Modular Edition) is online!")
		fmt.Println("🚀 Primary Secure Access Gateway Node Endpoint Proxy: http://localhost:8080/dashboard")
		fmt.Println("📊 Real-Time Operational Cluster Telemetry Dashboard: http://localhost:8080/metrics")

		serverRunError := primaryServerInstance.ListenAndServe()
		if serverRunError != nil && serverRunError != http.ErrServerClosed {
			fmt.Printf("❌ EMERGENCY KERNEL PANIC: Port socket binding sequence failed: %v\n", serverRunError)
			os.Exit(1)
		}
	}()

	interceptedSignal := <-shutdownSignalChannel
	fmt.Printf("\n[🛑 GRACEFUL INTERRUPT DETECTED] OS Signal caught: %v. Initiating safe platform offboarding...\n", interceptedSignal)

	shutdownContextWindow, cancelShutdownTimeout := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdownTimeout()

	shutdownExecutionError := primaryServerInstance.Shutdown(shutdownContextWindow)
	if shutdownExecutionError != nil {
		fmt.Printf("❌ SHUTDOWN TIMEOUT BREACHED: Forces system termination exception: %v\n", shutdownExecutionError)
	} else {
		fmt.Println("[🏁 SAFE STATE TERMINATION] Secure Core shutdown completed cleanly. Zero data leaks, all resources released.")
	}
}
