package keyfinder

import (
	"net/url"
	"strings"
	"time"
)

// checkReact2ShellIndicatorsSafe performs detection-only checks for RSC/React2Shell-like
// misconfigurations. It does NOT send exploit payloads and does not extract secrets.
func (kf *KeyFinder) checkReact2ShellIndicatorsSafe(baseURL string) {
	paths := kf.settings.KeyFinder.React2ShellPaths
	if len(paths) == 0 {
		return
	}

	base, err := url.Parse(baseURL)
	if err != nil {
		return
	}

	indicators := []string{
		"eval(", "function(", "require(", "process.env",
		"__nextjs_original-stack-frames", "error:", "cannot find module",
		"referenceerror", "typeerror", "syntaxerror",
		"/etc/passwd", "rsc", "__rsc", "react server component", "next.js",
		"serverruntimeconfig", "runtimeconfig", "__next_data__",
	}

	for _, reactPath := range paths {
		ref, err := url.Parse(reactPath)
		if err != nil {
			continue
		}
		reactURL := base.ResolveReference(ref).String()

		for retry := 0; retry < 2; retry++ {
			content, ok := kf.fetchWithTimeout(reactURL, 30*time.Second)
			if !ok {
				if retry == 0 {
					time.Sleep(time.Second)
				}
				continue
			}

			// Detection-only: look for indicators in the response.
			var matched string
			lc := strings.ToLower(content)
			for _, ind := range indicators {
				if ind == "" {
					continue
				}
				if strings.Contains(lc, strings.ToLower(ind)) {
					matched = ind
					break
				}
			}
			if matched != "" {
				printTimestamp("\033[31m[RCE]\033[0m indicator(s) detected at \033[36m%s\033[0m (%s) — exploit disabled", reactURL, matched)
				kf.safeAppendVulnFinding("react2shell_indicator", baseURL, reactPath, "indicator="+matched)
			}

			// Stop at first successful response attempt; detection is per endpoint.
			break
		}
	}
}

