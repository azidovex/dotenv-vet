package report

import (
	"encoding/json"
	"io"

	"github.com/azidovex/dotenv-vet/internal/model"
)

func renderJSON(w io.Writer, rep model.Report) error {
	if rep.Findings == nil {
		rep.Findings = []model.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}
