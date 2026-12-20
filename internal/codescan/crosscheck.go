package codescan

import (
	"fmt"
	"sort"

	"github.com/azidovex/dotenv-vet/internal/model"
)

// Rule IDs emitted by CrossCheck.
const (
	RuleUndefinedEnv = "code/undefined-env"
	RuleUnusedEnv    = "code/unused-env"
)

// DefaultIgnoreKeys returns standard OS, shell, runtime, and CI environment
// variables that are normally provided by the execution environment rather
// than a project's .env file.
func DefaultIgnoreKeys() map[string]bool {
	keys := []string{
		"PATH", "HOME", "USER", "LOGNAME", "PWD", "OLDPWD",
		"SHELL", "TERM", "TMPDIR", "TEMP", "TMP",
		"LANG", "LC_ALL", "LC_CTYPE", "TZ",
		"HOSTNAME", "HOST", "EDITOR", "VISUAL", "PAGER", "DISPLAY",
		"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
		"CI", "GITHUB_ACTIONS", "GITHUB_WORKSPACE", "GITHUB_SHA",
		"GITHUB_REF", "GITHUB_REPOSITORY", "GITHUB_TOKEN", "RUNNER_OS",
		"GITLAB_CI", "CIRCLECI", "TRAVIS", "BUILDKITE",
		"NODE_ENV", "NO_COLOR", "FORCE_COLOR", "COLORTERM",
		"GOPATH", "GOROOT", "GOOS", "GOARCH", "CGO_ENABLED",
		"CARGO_PKG_VERSION", "CARGO_MANIFEST_DIR",
		"PYTHONPATH", "VIRTUAL_ENV",
	}
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

// CrossCheck compares code references against declared .env keys and .env.schema
// keys, returning:
//   - CategoryMissing findings (RuleUndefinedEnv) for variables referenced in
//     code that are absent from both envKeys and schemaKeys.
//   - CategoryUnused findings (RuleUnusedEnv) for variables declared in envKeys
//     that are never referenced in code.
//
// Standard system variables (DefaultIgnoreKeys) are ignored unless explicitly
// overridden to false in ignoreKeys. Additional keys set to true in ignoreKeys
// are also skipped.
func CrossCheck(
	refs []model.CodeRef,
	envKeys map[string]model.Location,
	schemaKeys map[string]model.Location,
	ignoreKeys map[string]bool,
) []model.Finding {
	ignored := DefaultIgnoreKeys()
	for k, v := range ignoreKeys {
		ignored[k] = v
	}

	// Build a deterministic first-occurrence map of referenced keys.
	sortedRefs := make([]model.CodeRef, len(refs))
	copy(sortedRefs, refs)
	sort.Slice(sortedRefs, func(i, j int) bool {
		if sortedRefs[i].File != sortedRefs[j].File {
			return sortedRefs[i].File < sortedRefs[j].File
		}
		if sortedRefs[i].Line != sortedRefs[j].Line {
			return sortedRefs[i].Line < sortedRefs[j].Line
		}
		return sortedRefs[i].Key < sortedRefs[j].Key
	})

	referenced := make(map[string]model.CodeRef, len(sortedRefs))
	for _, ref := range sortedRefs {
		if _, exists := referenced[ref.Key]; !exists {
			referenced[ref.Key] = ref
		}
	}

	// Collect all known declared keys for typo suggestions.
	knownKeys := make([]string, 0, len(envKeys)+len(schemaKeys))
	knownSet := make(map[string]struct{}, len(envKeys)+len(schemaKeys))
	for k := range envKeys {
		if _, ok := knownSet[k]; !ok {
			knownSet[k] = struct{}{}
			knownKeys = append(knownKeys, k)
		}
	}
	for k := range schemaKeys {
		if _, ok := knownSet[k]; !ok {
			knownSet[k] = struct{}{}
			knownKeys = append(knownKeys, k)
		}
	}
	sort.Strings(knownKeys)

	var findings []model.Finding

	// 1. Undefined/missing vars: referenced in code, absent from envKeys & schemaKeys.
	refKeys := make([]string, 0, len(referenced))
	for k := range referenced {
		refKeys = append(refKeys, k)
	}
	sort.Strings(refKeys)

	for _, key := range refKeys {
		if ignored[key] {
			continue
		}
		_, inEnv := envKeys[key]
		_, inSchema := schemaKeys[key]
		if !inEnv && !inSchema {
			ref := referenced[key]
			hint := fmt.Sprintf("Add %s to .env and .env.schema, or ignore it if supplied externally.", key)
			if suggestion := closestKey(key, knownKeys); suggestion != "" {
				hint = fmt.Sprintf("Did you mean %q? Otherwise add %s to .env and .env.schema.", suggestion, key)
			}
			findings = append(findings, model.Finding{
				RuleID:   RuleUndefinedEnv,
				Severity: model.SeverityError,
				Category: model.CategoryMissing,
				Message:  fmt.Sprintf("environment variable %q is referenced in code (%s) but not defined in .env or .env.schema", key, ref.Expr),
				Key:      key,
				Location: model.Location{
					File: ref.File,
					Line: ref.Line,
				},
				Hint: hint,
			})
		}
	}

	// 2. Unused vars: declared in envKeys, never referenced in code.
	declaredKeys := make([]string, 0, len(envKeys))
	for k := range envKeys {
		declaredKeys = append(declaredKeys, k)
	}
	sort.Strings(declaredKeys)

	for _, key := range declaredKeys {
		if ignored[key] {
			continue
		}
		if _, used := referenced[key]; !used {
			loc := envKeys[key]
			findings = append(findings, model.Finding{
				RuleID:   RuleUnusedEnv,
				Severity: model.SeverityWarning,
				Category: model.CategoryUnused,
				Message:  fmt.Sprintf("environment variable %q is declared in .env but never referenced in source code", key),
				Key:      key,
				Location: loc,
				Hint:     "Remove the unused variable or confirm it is consumed by an external runtime.",
			})
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity.Rank() != findings[j].Severity.Rank() {
			return findings[i].Severity.Rank() > findings[j].Severity.Rank()
		}
		if findings[i].Location.File != findings[j].Location.File {
			return findings[i].Location.File < findings[j].Location.File
		}
		if findings[i].Location.Line != findings[j].Location.Line {
			return findings[i].Location.Line < findings[j].Location.Line
		}
		if findings[i].Key != findings[j].Key {
			return findings[i].Key < findings[j].Key
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	return findings
}

func closestKey(target string, candidates []string) string {
	best := ""
	bestDist := 3 // max edit distance of 2
	for _, c := range candidates {
		if absInt(len(target)-len(c)) >= bestDist {
			continue
		}
		d := levenshtein(target, c)
		if d > 0 && d < bestDist {
			bestDist = d
			best = c
		}
	}
	return best
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}
