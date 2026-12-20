package gen

import (
	"strings"
	"testing"

	"github.com/azidovex/dotenv-vet/internal/dotenv"
	"github.com/azidovex/dotenv-vet/internal/model"
	"github.com/azidovex/dotenv-vet/internal/schema"
)

func TestGenExample_StripsSecretsAndPreservesOrder(t *testing.T) {
	rawEnv := `# Application settings
APP_ENV=development
PORT=8080
# Database connection
DATABASE_URL=postgres://admin:SuperSecretPass99!@db.internal:5432/prod
# Auth & third-party keys
JWT_SECRET=a9f3e8c1d7b2406f9e5a8c3d1b7e4f2a9c6d8e1f3a5b7c9d
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
CUSTOM_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz
export GREETING="hello world"
EMPTY_WITH_DEFAULT=
`
	envFile, err := dotenv.Parse(strings.NewReader(rawEnv), ".env")
	if err != nil {
		t.Fatalf("dotenv.Parse failed: %v", err)
	}

	rawSchema := `
APP_ENV=enum(development,staging,production) required
PORT=port default(8080)
DATABASE_URL=url required secret
JWT_SECRET=string required secret
EMPTY_WITH_DEFAULT=string default(fallback_val)
`
	sch, err := schema.Parse(strings.NewReader(rawSchema), ".env.schema")
	if err != nil {
		t.Fatalf("schema.Parse failed: %v", err)
	}

	got := GenExample(envFile, sch)

	// Verify safe non-secret values, comments, export prefix, and schema default are preserved.
	for _, want := range []string{
		"# Application settings",
		"APP_ENV=development",
		"PORT=8080",
		"DATABASE_URL=YOUR_DATABASE_URL_HERE",
		"JWT_SECRET=YOUR_JWT_SECRET_HERE",
		"AWS_ACCESS_KEY_ID=YOUR_AWS_ACCESS_KEY_ID_HERE",
		"CUSTOM_TOKEN=YOUR_CUSTOM_TOKEN_HERE",
		`export GREETING="hello world"`,
		"EMPTY_WITH_DEFAULT=fallback_val",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("GenExample missing %q in:\n%s", want, got)
		}
	}

	// Verify key ordering is preserved (APP_ENV before PORT before DATABASE_URL).
	idxApp := strings.Index(got, "APP_ENV=")
	idxPort := strings.Index(got, "PORT=")
	idxDB := strings.Index(got, "DATABASE_URL=")
	if !(idxApp < idxPort && idxPort < idxDB) {
		t.Errorf("key order not preserved:\n%s", got)
	}

	// SECURITY INVARIANT: no raw secret may appear in generated .env.example.
	forbidden := []string{
		"SuperSecretPass99!",
		"a9f3e8c1d7b2406f9e5a8c3d1b7e4f2a9c6d8e1f3a5b7c9d",
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_1234567890abcdefghijklmnopqrstuvwxyz",
	}
	for _, sec := range forbidden {
		if strings.Contains(got, sec) {
			t.Errorf("SECURITY VIOLATION: raw secret %q leaked into GenExample output:\n%s", sec, got)
		}
	}
}

func TestGenSchema_InfersTypesAndSecrets(t *testing.T) {
	fakeStripe := "sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWxYz123456"
	rawEnv := `# Server port
PORT=8080
DEBUG=true
MAX_RETRIES=5
RATE_LIMIT=12.5
API_URL=https://api.example.com/v1
SUPPORT_EMAIL=ops@example.com
APP_NAME=dotenv-vet
OPTIONAL_NOTE=
API_SECRET=` + fakeStripe + `
RAW_LEAK=ghp_1234567890abcdefghijklmnopqrstuvwxyz
`
	envFile, err := dotenv.Parse(strings.NewReader(rawEnv), ".env")
	if err != nil {
		t.Fatalf("dotenv.Parse failed: %v", err)
	}

	got := GenSchema(envFile)

	for _, want := range []string{
		"# Server port",
		"PORT=port required",
		"DEBUG=bool required",
		"MAX_RETRIES=int required",
		"RATE_LIMIT=float required",
		"API_URL=url required",
		"SUPPORT_EMAIL=email required",
		"APP_NAME=string required",
		"OPTIONAL_NOTE=string\n",
		"API_SECRET=string required secret",
		"RAW_LEAK=string required secret",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("GenSchema missing %q in:\n%s", want, got)
		}
	}

	// Generated schema must parse cleanly with zero errors.
	parsed, err := schema.Parse(strings.NewReader(got), ".env.schema")
	if err != nil {
		t.Fatalf("schema.Parse(GenSchema) error: %v", err)
	}
	if len(parsed.Errors) > 0 {
		t.Errorf("generated schema had parse errors: %+v\nschema:\n%s", parsed.Errors, got)
	}

	// SECURITY INVARIANT: no raw secret may appear in generated .env.schema.
	for _, sec := range []string{
		fakeStripe,
		"ghp_1234567890abcdefghijklmnopqrstuvwxyz",
	} {
		if strings.Contains(got, sec) {
			t.Errorf("SECURITY VIOLATION: raw secret %q leaked into GenSchema output:\n%s", sec, got)
		}
	}
}

func TestGenSchemaFromRefs(t *testing.T) {
	refs := []model.CodeRef{
		{Key: "PORT", File: "main.go", Line: 10},
		{Key: "DATABASE_URL", File: "main.go", Line: 11},
		{Key: "JWT_SECRET", File: "main.go", Line: 12},
		{Key: "SUPPORT_EMAIL", File: "main.go", Line: 13},
		{Key: "PORT", File: "other.go", Line: 4}, // duplicate ref
	}
	got := GenSchemaFromRefs(refs)
	for _, want := range []string{
		"DATABASE_URL=url required",
		"JWT_SECRET=string required secret",
		"PORT=port required",
		"SUPPORT_EMAIL=email required",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("GenSchemaFromRefs missing %q in:\n%s", want, got)
		}
	}
	if strings.Count(got, "PORT=") != 1 {
		t.Errorf("expected deduplicated PORT rule, got:\n%s", got)
	}
}

func TestGenNilAndEmptyInputs(t *testing.T) {
	if got := GenExample(nil, nil); got != "" {
		t.Errorf("GenExample(nil) = %q, want empty", got)
	}
	if got := GenSchema(nil); got != "" {
		t.Errorf("GenSchema(nil) = %q, want empty", got)
	}
	if got := GenSchemaFromRefs(nil); got != "" {
		t.Errorf("GenSchemaFromRefs(nil) = %q, want empty", got)
	}
	if got := formatEnvValue("simple"); got != "simple" {
		t.Errorf("formatEnvValue(simple) = %q", got)
	}
	if got := formatEnvValue("has # comment"); got != `"has # comment"` {
		t.Errorf("formatEnvValue(has # comment) = %q", got)
	}
}
