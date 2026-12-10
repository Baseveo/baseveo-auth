package oauth

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	// microsoftAuthority is the Microsoft identity platform (Entra ID and personal accounts).
	microsoftAuthority = "https://login.microsoftonline.com/"
	// microsoftTenantPlaceholder is what the issuer of the multi-tenant discovery documents
	// (common, organizations) holds in place of the tenant ID.
	microsoftTenantPlaceholder = "{tenantid}"
	// MicrosoftConsumersTenant is the tenant ID of personal Microsoft accounts (Outlook.com, Xbox…).
	MicrosoftConsumersTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
)

// microsoftTenantID matches a tenant ID, a GUID.
var microsoftTenantID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// microsoftIssuer matches the issuer of an ID token from a given tenant.
var microsoftIssuer = regexp.MustCompile(`^https://login\.microsoftonline\.com/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/v2\.0$`)

// MicrosoftSettings configure Microsoft sign-in.
type MicrosoftSettings struct {
	Credentials Credentials
	// Tenant is who may sign in: common (work, school and personal accounts), organizations
	// (work and school accounts), consumers (personal accounts), or one tenant, by ID or domain.
	Tenant string
}

// NewMicrosoft returns the Microsoft provider: OpenID Connect, with the issuer of the
// multi-tenant endpoints, which depends on the account's tenant, and Microsoft's rule for
// trusting addresses.
func NewMicrosoft(settings MicrosoftSettings, client *http.Client, now func() time.Time) *OIDCProvider {
	tenant := settings.Tenant
	if tenant == "" {
		tenant = "common"
	}
	provider := NewOIDC(OIDCSettings{
		Name:        "microsoft",
		Issuer:      microsoftAuthority + tenant + "/v2.0",
		Credentials: settings.Credentials,
		Scopes:      []string{"email", "profile"},
	}, client, now)
	provider.quirks = oidcQuirks{
		acceptsDocumentIssuer: func(documentIssuer string) bool {
			if microsoftTenantID.MatchString(tenant) {
				return documentIssuer == microsoftAuthority+tenant+"/v2.0"
			}
			// common and organizations name a placeholder; consumers and a domain name the ID of
			// their tenant.
			return documentIssuer == microsoftAuthority+microsoftTenantPlaceholder+"/v2.0" || microsoftIssuer.MatchString(documentIssuer)
		},
		tokenIssuer: func(documentIssuer string, claims idTokenClaims) (string, error) {
			return microsoftTokenIssuer(tenant, documentIssuer, claims.TenantID)
		},
		profile: func(claims idTokenClaims, _ CodeExchange, profile Profile) (Profile, error) {
			profile.EmailVerified = microsoftEmailVerified(claims)
			return profile, nil
		},
	}
	return provider
}

// microsoftTokenIssuer is the issuer the ID token must carry: the document's, with the account's
// tenant in place of the placeholder. organizations refuses personal accounts, which the
// multi-tenant endpoint would otherwise let through.
func microsoftTokenIssuer(tenant, documentIssuer, tenantID string) (string, error) {
	if !strings.Contains(documentIssuer, microsoftTenantPlaceholder) {
		return documentIssuer, nil
	}
	if !microsoftTenantID.MatchString(tenantID) {
		return "", fmt.Errorf("invalid tenant ID %q", tenantID)
	}
	if tenant == "organizations" && tenantID == MicrosoftConsumersTenant {
		return "", errors.New("a personal account signed in, but only work and school accounts are allowed")
	}
	return strings.Replace(documentIssuer, microsoftTenantPlaceholder, tenantID, 1), nil
}

// microsoftEmailVerified tells whether the address can be trusted. Microsoft sends no
// email_verified, and a work or school tenant can give its users any address, including one
// that belongs to someone else: trusting it would let one tenant take over accounts. The address
// is trusted for a personal account, which Microsoft verifies, or when the optional xms_edov
// claim says that the tenant owns the address's domain.
func microsoftEmailVerified(claims idTokenClaims) bool {
	return claims.TenantID == MicrosoftConsumersTenant || bool(claims.EmailDomainOwnerVerified)
}
