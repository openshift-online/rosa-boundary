package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/openshift-online/rosa-boundary/internal/credentials/ocm/endpoints"
	"gopkg.in/yaml.v3"
)

const catalogLimit = 1 << 20

var (
	digestPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	accountPattern    = regexp.MustCompile(`^[0-9]{12}$`)
	rolePattern       = regexp.MustCompile(`^arn:aws[a-z-]*:iam::([0-9]{12}):role/(?:[a-zA-Z0-9_+=,.@-]+/)*[a-zA-Z0-9_+=,.@-]+$`)
	regionPattern     = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-[0-9]+$`)
	filesystemPattern = regexp.MustCompile(`^fs-[0-9a-f]+$`)
)

// ManagedProfile identifies the source and the last imported settings without
// storing a second copy of the profile or the download URL.
type ManagedProfile struct {
	Source   string `yaml:"source_sha256"`
	Baseline string `yaml:"profile_sha256"`
}

// Catalog is a validated snapshot from an explicitly requested HTTPS URL.
type Catalog struct {
	source   string
	profiles map[string]Profile
}

func httpsURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") {
		return nil, fmt.Errorf("expected an HTTPS URL without user information, a query, or a fragment")
	}
	return u, nil
}

// FetchCatalog retrieves one raw YAML document without following redirects.
func FetchCatalog(ctx context.Context, rawURL, bearer string) (*Catalog, error) {
	u, err := httpsURL(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Path == "" || u.Path == "/" || strings.HasSuffix(u.Path, "/") {
		return nil, fmt.Errorf("catalog URL must point directly to the YAML file")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("invalid catalog request")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	client := http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("catalog download failed; check network access, TLS trust, and the direct URL")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("catalog download returned HTTP %d; check the direct URL and read access (redirects are not followed)", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, catalogLimit+1))
	if err != nil {
		return nil, fmt.Errorf("could not read catalog response")
	}
	if len(data) > catalogLimit {
		return nil, fmt.Errorf("catalog exceeds 1 MiB")
	}
	profiles, err := decodeCatalog(data)
	if err != nil {
		return nil, err
	}
	return &Catalog{source: digest([]byte(u.String())), profiles: profiles}, nil
}

func decodeCatalog(data []byte) (map[string]Profile, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var root, extra yaml.Node
	if decoder.Decode(&root) != nil || decoder.Decode(&extra) != io.EOF ||
		len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode || root.Content[0].Tag != "!!map" || len(root.Content[0].Content) != 4 {
		return nil, fmt.Errorf("catalog must be one YAML mapping with version and profiles")
	}
	var version, profiles *yaml.Node
	for i := 0; i < 4; i += 2 {
		key, value := root.Content[0].Content[i], root.Content[0].Content[i+1]
		if key.Tag != "!!str" {
			return nil, fmt.Errorf("invalid catalog field")
		}
		switch key.Value {
		case "version":
			version = value
		case "profiles":
			profiles = value
		}
	}
	if version == nil || version.Kind != yaml.ScalarNode || version.Tag != "!!int" || version.Value != "1" {
		return nil, fmt.Errorf("catalog version must be the integer 1")
	}
	if profiles == nil || profiles.Kind != yaml.MappingNode || profiles.Tag != "!!map" || len(profiles.Content) == 0 {
		return nil, fmt.Errorf("catalog profiles must be a non-empty mapping")
	}
	for i := 0; i < len(profiles.Content); i += 2 {
		key, value := profiles.Content[i], profiles.Content[i+1]
		if key.Tag != "!!str" || !profileNamePattern.MatchString(key.Value) || value.Kind != yaml.MappingNode || value.Tag != "!!map" {
			return nil, fmt.Errorf("catalog contains an invalid profile name or mapping")
		}
		for j := 0; j < len(value.Content); j += 2 {
			field, setting := value.Content[j], value.Content[j+1]
			tag := "!!str"
			if field.Value == "oidc_use_device_code" {
				tag = "!!bool"
			}
			if field.Tag != "!!str" || setting.Kind != yaml.ScalarNode || setting.Tag != tag {
				return nil, fmt.Errorf("catalog profile %q contains an invalid field type", key.Value)
			}
		}
	}
	var catalog struct {
		Version  int                `yaml:"version"`
		Profiles map[string]Profile `yaml:"profiles"`
	}
	decoder = yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&catalog); err != nil {
		// YAML errors can quote values from an untrusted response.
		return nil, fmt.Errorf("catalog contains unknown or duplicate fields or profiles")
	}
	for name, p := range catalog.Profiles {
		if err := validateCatalogProfile(p); err != nil {
			return nil, fmt.Errorf("catalog profile %q: %w", name, err)
		}
	}
	return catalog.Profiles, nil
}

func validateCatalogProfile(p Profile) error {
	for _, field := range []struct{ name, value string }{
		{"project", p.Project}, {"environment", p.Environment}, {"keycloak_realm", p.KeycloakRealm},
		{"oidc_client_id", p.OIDCClientID}, {"lambda_function_name", p.LambdaFunctionName}, {"ecs_cluster_name", p.ClusterName},
	} {
		if !profileNamePattern.MatchString(field.value) {
			return fmt.Errorf("invalid or missing %s", field.name)
		}
	}
	if !accountPattern.MatchString(p.AccountID) || !regionPattern.MatchString(p.AWSRegion) || !filesystemPattern.MatchString(p.EFSFilesystemID) {
		return fmt.Errorf("invalid or missing account_id, aws_region, or efs_filesystem_id")
	}
	for _, role := range []struct{ name, value string }{{"invoker_role_arn", p.InvokerRoleARN}, {"sre_role_arn", p.SRERoleARN}} {
		match := rolePattern.FindStringSubmatch(role.value)
		if len(match) != 2 || match[1] != p.AccountID {
			return fmt.Errorf("%s must be an IAM role in account_id", role.name)
		}
	}
	u, err := httpsURL(p.KeycloakURL)
	if err != nil || u.RawPath != "" || !regexpKeycloakPath.MatchString(u.Path) {
		return fmt.Errorf("keycloak_url must be an HTTPS Keycloak base URL without credentials")
	}
	switch p.OCMURL {
	case "", endpoints.ProductionURL, endpoints.StagingURL, endpoints.IntegrationURL:
	default:
		return fmt.Errorf("ocm_url must be an approved canonical OCM URL")
	}
	return nil
}

var regexpKeycloakPath = regexp.MustCompile(`^(?:/[a-zA-Z0-9_-]+)*/?$`)

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func profileDigest(p Profile) string {
	// Profile contains only YAML-serializable scalars.
	data, _ := yaml.Marshal(p)
	return digest(data)
}

// CatalogChange describes a proposed import without exposing profile values.
type CatalogChange struct {
	Name     string   `json:"profile"`
	New      bool     `json:"new"`
	Approval string   `json:"approval,omitempty"`
	Identity []string `json:"identity_changes,omitempty"`
	profile  Profile
	baseline string
}

// Plan reports only changes. A profile matching the catalog but not tracked by
// it still requires approval before the catalog can manage it.
func (c *Catalog) Plan(f *ProfilesFile) []CatalogChange {
	changes := make([]CatalogChange, 0)
	for name, profile := range c.profiles {
		old, exists := f.Profiles[name]
		tracked := f.ManagedProfiles[name]
		nextHash, oldHash := profileDigest(profile), profileDigest(old)
		if exists && tracked.Source == c.source && tracked.Baseline == nextHash && oldHash == nextHash {
			continue
		}
		change := CatalogChange{Name: name, New: !exists, profile: profile, baseline: nextHash}
		if exists {
			switch {
			case tracked.Source == "":
				change.Approval = "unmanaged local profile"
			case tracked.Source != c.source:
				change.Approval = "managed by another catalog URL"
			case tracked.Baseline != oldHash:
				change.Approval = "locally modified profile"
			}
			if old.AccountID != profile.AccountID {
				change.Identity = append(change.Identity, "AWS account")
			}
			if old.KeycloakURL != profile.KeycloakURL || old.KeycloakRealm != profile.KeycloakRealm {
				change.Identity = append(change.Identity, "OIDC issuer")
			}
			if len(change.Identity) > 0 && change.Approval == "" {
				change.Approval = "deployment identity change"
			}
		}
		changes = append(changes, change)
	}
	slices.SortFunc(changes, func(a, b CatalogChange) int { return strings.Compare(a.Name, b.Name) })
	return changes
}

// Apply applies an approved plan without selecting or removing any profile.
func (c *Catalog) Apply(f *ProfilesFile, changes []CatalogChange) {
	if f.ManagedProfiles == nil {
		f.ManagedProfiles = make(map[string]ManagedProfile)
	}
	for _, change := range changes {
		f.Profiles[change.Name] = change.profile
		f.ManagedProfiles[change.Name] = ManagedProfile{Source: c.source, Baseline: change.baseline}
	}
}
