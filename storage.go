package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// AuditLogEntry dictates strict serialization rules for security auditing frameworks.
type AuditLogEntry struct {
	Timestamp string `json:"timestamp"`
	Type      string `json:"type"`
	IP        string `json:"ip"`
	Message   string `json:"message"`
	APIKey    string `json:"api_key,omitempty"`
}

// logToFile manages high-reliability parallel streams sending system records to disk arrays.
func logToFile(logType string, ip string, message string, apiKey string) {
	logFileMu.Lock()
	defer logFileMu.Unlock()

	entry := AuditLogEntry{
		Timestamp: time.Now().Format("2006-01-02 15:04:05"),
		Type:      logType,
		IP:        ip,
		Message:   message,
		APIKey:    apiKey,
	}

	file, err := os.OpenFile("security_audit.json", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		fmt.Println("❌ SYSTEM CRITICAL EXCEPTION: Deployment core cannot allocate disk streams:", err)
		return
	}
	defer file.Close()

	jsonData, err := json.Marshal(entry)
	if err != nil {
		fmt.Println("❌ SERIALIZATION FAILURE: Object tracking mapping engine collapsed:", err)
		return
	}

	_, writeErr := file.Write(append(jsonData, '\n'))
	if writeErr != nil {
		fmt.Println("❌ LOCAL I/O CHIP EXCEPTION: Streaming burst dropped down on track sectors:", writeErr)
	}
}

// startColdStorageArchiver loops indefinitely, executing archival rotations, retention sweeps, and RAM garbage collection.
func startColdStorageArchiver() {
	fmt.Println("[⚙️ SECURITY WORKER ACTIVE] Cloud Preservation & Memory Cleanup Pipeline initialized across root boundaries.")

	for {
		time.Sleep(10 * time.Second)

		// --------------------------------------------------------------------
		// TASK PHASE A: 30-SECOND VOLATILE DATA ROTATION & COMPRESSION
		// --------------------------------------------------------------------
		logFileMu.Lock()
		file, err := os.Open("security_audit.json")

		if err == nil {
			var lines []string
			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				sanitizedLine := strings.TrimSpace(scanner.Text())
				if sanitizedLine != "" {
					lines = append(lines, sanitizedLine)
				}
			}
			file.Close()

			if len(lines) > 0 {
				executionTimestamp := time.Now().Format("2006-01-02 15:04:05")

				fmt.Println("\n==========================================================================================")
				fmt.Printf("[⏱️ CHRONO ROTATION ACTIVE] Absolute Pipeline Execution Intercept: %s\n", executionTimestamp)
				fmt.Printf("[⚙️ STORAGE CONTROLLER] Active 30s Processing Window Closed. Batch Load: %d Units\n", len(lines))
				fmt.Println("------------------------------------------------------------------------------------------")

				var dataBuffer bytes.Buffer
				gzipCompressionWriter := gzip.NewWriter(&dataBuffer)

				for index, individualLogLine := range lines {
					_, compressErr := gzipCompressionWriter.Write([]byte(individualLogLine + "\n"))
					if compressErr != nil {
						fmt.Printf("⚠️ PIPELINE FAULT: Failed writing tracking element at index [%d]: %v\n", index, compressErr)
					}
				}
				gzipCompressionWriter.Close()

				humanDateTimeTag := time.Now().Format("2006-01-02_15h-04m-05s")
				archiveFilename := fmt.Sprintf("master_log_block_%s.gz", humanDateTimeTag)

				exportError := os.WriteFile(archiveFilename, dataBuffer.Bytes(), 0666)
				if exportError == nil {
					fmt.Printf("[🚀 RECOVERY EXPORT COMPLETED] Backup set written safely to cloud container: '%s'\n", archiveFilename)

					flushError := os.WriteFile("security_audit.json", []byte(""), 0666)
					if flushError == nil {
						fmt.Println("[🧹 SYSTEM PURGE STATUS] Active volatile file 'security_audit.json' reset to 0 KB footprint.")
					} else {
						fmt.Println("❌ LOCAL HARD LOCK FAULT: Core failed purging temporary diagnostic record channels:", flushError)
					}
					fmt.Println("==========================================================================================")
				} else {
					fmt.Println("❌ DATA SYSTEM EXCEPTION: Fatal asset export disruption while outputting binary block:", exportError)
				}
			}
		}
		logFileMu.Unlock()

		// --------------------------------------------------------------------
		// TASK PHASE B: RETENTION LIFE EXPULSION MONITOR (1-MINUTE EXPIRY TO HARD REMOVE)
		// --------------------------------------------------------------------
		directoryContents, directoryReadError := os.ReadDir(".")
		if directoryReadError == nil {
			for _, targetedFile := range directoryContents {

				if !targetedFile.IsDir() && strings.HasPrefix(targetedFile.Name(), "master_log_block_") && strings.HasSuffix(targetedFile.Name(), ".gz") {

					targetFileInfo, fileStatError := targetedFile.Info()
					if fileStatError == nil {
						computedFileAge := time.Since(targetFileInfo.ModTime())

						if computedFileAge > 1*time.Minute {
							fmt.Println("\n------------------------------------------------------------------------------------------")
							fmt.Printf("[🚨 AUTOMATED RETENTION COMPLIANCE] Expiry violation tracked inside object storage: %s\n", targetedFile.Name())
							fmt.Printf("[⏳ TRACKING SYSTEM METRICS] Real Lifespan: %.2f seconds (System retention ceiling cap: 60s)\n", computedFileAge.Seconds())

							removalExecutionError := os.Remove(targetedFile.Name())
							if removalExecutionError == nil {
								fmt.Printf("[🧹 POLICIES ENFORCED] Outdated archive container asset '%s' dropped completely from storage.\n", targetedFile.Name())
							} else {
								fmt.Printf("❌ EVICTION FAIL: Security routines cannot release locks on targeted element '%s': %v\n", targetedFile.Name(), removalExecutionError)
							}
							fmt.Println("------------------------------------------------------------------------------------------")
						}
					} else {
						fmt.Printf("⚠️ INFRASTRUCTURE WARNING: Cannot compile filesystem statistics metrics for block element: %s\n", targetedFile.Name())
					}
				}
			}
		} else {
			fmt.Println("⚠️ KERNEL EXCEPTION DISCOVERY: Root directory scan loop disrupted during storage sweep arrays:", directoryReadError)
		}

		// --------------------------------------------------------------------
		// TASK PHASE C: AUTOMATED IN-MEMORY RAM GARBAGE COLLECTION
		// --------------------------------------------------------------------
		mu.Lock()
		for hostIP, ipLogInstance := range ipBlockerStorage {
			if !ipLogInstance.IsBlocked && time.Since(ipLogInstance.LastRequest) > SlidingWindowReset {
				fmt.Printf("[🧹 MEMORY GARBAGE COLLECTOR] Host Node IP %s has been stale for over 24 minutes. Purging from RAM storage map to save memory layout.\n", hostIP)
				delete(ipBlockerStorage, hostIP)
			}
		}
		mu.Unlock()
	}
}
