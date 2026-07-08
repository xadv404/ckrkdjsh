package keyfinder

import (
	"net/url"
	"time"
)

// scanPathsSafe checks configured sensitive paths and reports only indicators
// (no extraction of secret values, no routing/validation).
func (kf *KeyFinder) scanPathsSafe(baseURL string) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return
	}

	maxRetries := 2
	if kf.settings.KeyFinder.Mode == "Mass" {
		maxRetries = 1
	}

	timeoutSec := kf.settings.KeyFinder.HttpTimeoutSeconds
	if timeoutSec < 15 {
		timeoutSec = 15
	}
	if kf.settings.KeyFinder.Mode == "Mass" && timeoutSec > 5 {
		timeoutSec = 5
	}

	for _, path := range kf.settings.KeyFinder.PathsToCheck {
		ref, err := url.Parse(path)
		if err != nil {
			continue
		}

		envURL := base.ResolveReference(ref).String()
		for retry := 0; retry < maxRetries; retry++ {
			content, ok := kf.fetchWithTimeout(envURL, time.Duration(timeoutSec)*time.Second)
			if !ok {
				continue
			}

			if matched, needle := safeContainsAny(content, detectionIndicators); matched {
				_ = needle
				kf.safeAppendVulnFinding("paths_exposure", baseURL, path, "indicators present in response")
			}
			// Detection-only: stop retrying once we have a response.
			break
		}
	}
}

