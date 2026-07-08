package keyfinder

import (
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// crawlJavaScriptSafe fetches JS files and looks for indicator strings,
// but it does not extract secret values or route them to Telegram.
func (kf *KeyFinder) crawlJavaScriptSafe(htmlContent, baseURL string) {
	// Extract script src attributes
	scriptRe := regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)
	matches := scriptRe.FindAllStringSubmatch(htmlContent, -1)

	base, err := url.Parse(baseURL)
	if err != nil {
		return
	}

	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		src := m[1]
		if src == bannedScriptURL {
			continue
		}
		ref, err := url.Parse(src)
		if err != nil {
			continue
		}

		scriptURL := base.ResolveReference(ref).String()
		if !strings.HasSuffix(scriptURL, ".js") && !strings.Contains(scriptURL, ".js?") {
			continue
		}

		wg.Add(1)
		sem <- struct{}{}
		go func(su string) {
			defer wg.Done()
			defer func() { <-sem }()

			content, ok := kf.fetchWithTimeout(su, 15*time.Second)
			if !ok {
				return
			}

			if matched, _ := safeContainsAny(content, detectionIndicators); matched {
				kf.safeAppendVulnFinding("js_exposure", baseURL, "js:"+su, "indicator strings present")
			}
		}(scriptURL)
	}
	wg.Wait()
}

