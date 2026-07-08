package keyfinder

import "time"

// detectGitExposureSafe checks for exposed .git metadata but does not dump or parse content.
func (kf *KeyFinder) detectGitExposureSafe(baseURL string) {
	timeoutSec := 10
	if kf.settings.KeyFinder.Mode == "Mass" {
		timeoutSec = 5
	}
	if !kf.checkGitRepository(baseURL, time.Duration(timeoutSec)*time.Second) {
		return
	}

	// We intentionally do not download repo content or extract secrets.
	kf.safeAppendVulnFinding("git_exposure", baseURL, "/.git", "exposed .git metadata detected")
}

