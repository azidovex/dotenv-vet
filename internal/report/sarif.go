package report

import (
	"encoding/json"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/azidovex/dotenv-vet/internal/model"
)

const (
	sarifSchemaURL = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion   = "2.1.0"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifToolComponent `json:"driver"`
}

type sarifToolComponent struct {
	Name           string                     `json:"name"`
	Version        string                     `json:"version,omitempty"`
	InformationURI string                     `json:"informationUri,omitempty"`
	Rules          []sarifReportingDescriptor `json:"rules"`
}

type sarifReportingDescriptor struct {
	ID                   string                       `json:"id"`
	ShortDescription     *sarifMultiformatMessage     `json:"shortDescription,omitempty"`
	DefaultConfiguration *sarifReportingConfiguration `json:"defaultConfiguration,omitempty"`
	Properties           *sarifPropertyBag            `json:"properties,omitempty"`
}

type sarifMultiformatMessage struct {
	Text string `json:"text"`
}

type sarifReportingConfiguration struct {
	Level string `json:"level"`
}

type sarifPropertyBag struct {
	Tags            []string `json:"tags,omitempty"`
	Category        string   `json:"category,omitempty"`
	Key             string   `json:"key,omitempty"`
	Hint            string   `json:"hint,omitempty"`
	RedactedSnippet string   `json:"redactedSnippet,omitempty"`
}

type sarifResult struct {
	RuleID     string            `json:"ruleId"`
	RuleIndex  int               `json:"ruleIndex"`
	Level      string            `json:"level"`
	Message    sarifMessage      `json:"message"`
	Locations  []sarifLocation   `json:"locations,omitempty"`
	Properties *sarifPropertyBag `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

func renderSARIF(w io.Writer, rep model.Report, opts Options) error {
	version := opts.Version
	if version == "" {
		version = "dev"
	}
	toolURI := opts.ToolURI
	if toolURI == "" {
		toolURI = DefaultToolURI
	}

	// Deduplicate rules from findings, sorted deterministically by RuleID.
	ruleMap := make(map[string]sarifReportingDescriptor)
	for _, f := range rep.Findings {
		ruleID := f.RuleID
		if ruleID == "" {
			ruleID = "dotenv-vet/" + string(f.Category)
		}
		if _, exists := ruleMap[ruleID]; exists {
			continue
		}
		desc := sarifRuleDescription(ruleID, f.Category)
		var tags []string
		if f.Category != "" {
			tags = []string{string(f.Category)}
		}
		ruleMap[ruleID] = sarifReportingDescriptor{
			ID:               ruleID,
			ShortDescription: &sarifMultiformatMessage{Text: desc},
			DefaultConfiguration: &sarifReportingConfiguration{
				Level: sarifLevel(f.Severity),
			},
			Properties: &sarifPropertyBag{
				Tags:     tags,
				Category: string(f.Category),
			},
		}
	}

	ruleIDs := make([]string, 0, len(ruleMap))
	for id := range ruleMap {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)

	rules := make([]sarifReportingDescriptor, 0, len(ruleIDs))
	ruleIndexByID := make(map[string]int, len(ruleIDs))
	for i, id := range ruleIDs {
		rules = append(rules, ruleMap[id])
		ruleIndexByID[id] = i
	}

	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		ruleID := f.RuleID
		if ruleID == "" {
			ruleID = "dotenv-vet/" + string(f.Category)
		}

		msgText := f.Message
		if f.Hint != "" {
			msgText += " (hint: " + f.Hint + ")"
		}

		res := sarifResult{
			RuleID:    ruleID,
			RuleIndex: ruleIndexByID[ruleID],
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: msgText},
		}

		uri := normalizeSARIFURI(f.Location.File)
		if uri == "" && rep.Target != "" {
			uri = normalizeSARIFURI(rep.Target)
		}
		if uri != "" {
			phys := sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: uri},
			}
			if f.Location.Line > 0 {
				reg := &sarifRegion{
					StartLine: f.Location.Line,
				}
				if f.Location.Column > 0 {
					reg.StartColumn = f.Location.Column
				}
				phys.Region = reg
			}
			res.Locations = []sarifLocation{{PhysicalLocation: phys}}
		}

		if f.Category != "" || f.Key != "" || f.Hint != "" || f.RedactedSnippet != "" {
			res.Properties = &sarifPropertyBag{
				Category:        string(f.Category),
				Key:             f.Key,
				Hint:            f.Hint,
				RedactedSnippet: f.RedactedSnippet,
			}
		}

		results = append(results, res)
	}

	doc := sarifLog{
		Schema:  sarifSchemaURL,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifToolComponent{
						Name:           "dotenv-vet",
						Version:        version,
						InformationURI: toolURI,
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func sarifLevel(s model.Severity) string {
	switch s {
	case model.SeverityError:
		return "error"
	case model.SeverityWarning:
		return "warning"
	case model.SeverityInfo:
		return "note"
	default:
		return "warning"
	}
}

func normalizeSARIFURI(path string) string {
	if path == "" {
		return ""
	}
	u := filepath.ToSlash(path)
	u = strings.TrimPrefix(u, "./")
	return u
}

func sarifRuleDescription(ruleID string, cat model.Category) string {
	switch cat {
	case model.CategorySchema:
		return "Environment variable schema validation rule (" + ruleID + ")"
	case model.CategoryMissing:
		return "Environment variable referenced in code is missing (" + ruleID + ")"
	case model.CategoryUnused:
		return "Declared environment variable is unused in code (" + ruleID + ")"
	case model.CategorySecret:
		return "Potential secret or credential exposure detected (" + ruleID + ")"
	case model.CategoryDrift:
		return "Environment configuration drift detected (" + ruleID + ")"
	case model.CategoryParse:
		return "Environment or schema syntax parse error (" + ruleID + ")"
	default:
		return "dotenv-vet rule " + ruleID
	}
}
