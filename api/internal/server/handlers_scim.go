package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/razorpay/slashdocs/api/internal/repo"
)

// SCIM 2.0 (RFC 7643, RFC 7644) user provisioning, for an identity provider
// such as Okta or Entra ID. It is on when SLASHDOCS_SCIM_TOKEN is set. The
// identity provider creates users before they sign in, so people can find
// and share with them, and deactivates users when they leave. Groups are not
// supported.

const (
	scimSchemaUser          = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimSchemaListResponse  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimSchemaPatchOp       = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimSchemaError         = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimSchemaServiceConfig = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	scimSchemaResourceType  = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	scimContentType         = "application/scim+json"
	scimDefaultCount        = 100
	scimMaxCount            = 200
	scimTypeInvalidFilter   = "invalidFilter"
	scimTypeInvalidSyntax   = "invalidSyntax"
	scimTypeInvalidValue    = "invalidValue"
	scimTypeInvalidPath     = "invalidPath"
	scimTypeUniqueness      = "uniqueness"
	scimTypeMutability      = "mutability"
	scimBearerPrefix        = "Bearer "
	scimUsersPath           = "/scim/v2/Users/"
	scimTimeFormat          = time.RFC3339
)

func registerSCIMRoutes(engine *gin.Engine, deps dependencies) {
	if deps.scimToken == "" {
		return
	}
	h := handlers{deps: deps}
	g := engine.Group("/scim/v2", requireSCIMToken(deps.scimToken))
	g.GET("/ServiceProviderConfig", h.scimServiceProviderConfig)
	g.GET("/ResourceTypes", h.scimResourceTypes)
	g.GET("/Users", h.scimListUsers)
	g.POST("/Users", h.scimCreateUser)
	g.GET("/Users/:id", h.scimGetUser)
	g.PUT("/Users/:id", h.scimReplaceUser)
	g.PATCH("/Users/:id", h.scimPatchUser)
	g.DELETE("/Users/:id", h.scimDeleteUser)
}

// requireSCIMToken checks the bearer token of the identity provider. It
// compares digests, so the comparison takes the same time for every token.
func requireSCIMToken(token string) gin.HandlerFunc {
	want := sha256.Sum256([]byte(token))
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		got := sha256.Sum256([]byte(strings.TrimPrefix(header, scimBearerPrefix)))
		if !strings.HasPrefix(header, scimBearerPrefix) || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			c.Header("WWW-Authenticate", `Bearer realm="scim"`)
			scimError(c, http.StatusUnauthorized, "", "a valid SCIM bearer token is required")
			c.Abort()
			return
		}
		c.Next()
	}
}

type scimName struct {
	Formatted  string `json:"formatted,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

type scimEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type scimMeta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location,omitempty"`
}

type scimUserResource struct {
	Schemas     []string    `json:"schemas"`
	ID          string      `json:"id"`
	ExternalID  string      `json:"externalId,omitempty"`
	UserName    string      `json:"userName"`
	Name        *scimName   `json:"name,omitempty"`
	DisplayName string      `json:"displayName,omitempty"`
	Emails      []scimEmail `json:"emails,omitempty"`
	Active      bool        `json:"active"`
	Meta        scimMeta    `json:"meta"`
}

// scimBool accepts a JSON boolean, or a string such as "False", which Entra
// ID sends in a PATCH.
type scimBool bool

func (b *scimBool) UnmarshalJSON(data []byte) error {
	var v bool
	if err := json.Unmarshal(data, &v); err == nil {
		*b = scimBool(v)
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	v, err := strconv.ParseBool(strings.ToLower(s))
	if err != nil {
		return err
	}
	*b = scimBool(v)
	return nil
}

// scimUserRequest is the body of a create or a replace, and the state that a
// PATCH changes. Attributes that slashdocs does not store are ignored.
type scimUserRequest struct {
	ExternalID  string      `json:"externalId"`
	UserName    string      `json:"userName"`
	Name        scimName    `json:"name"`
	DisplayName string      `json:"displayName"`
	Emails      []scimEmail `json:"emails"`
	Active      *scimBool   `json:"active"`
}

type scimPatchRequest struct {
	Schemas    []string `json:"schemas"`
	Operations []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	} `json:"Operations"`
}

type scimListResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []any    `json:"Resources"`
}

// scimRequestError is a client error that the handler answers with a SCIM
// error of status 400.
type scimRequestError struct {
	scimType string
	detail   string
}

func (e *scimRequestError) Error() string { return e.detail }

func (h handlers) scimServiceProviderConfig(c *gin.Context) {
	scimJSON(c, http.StatusOK, gin.H{
		"schemas":        []string{scimSchemaServiceConfig},
		"patch":          gin.H{"supported": true},
		"bulk":           gin.H{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         gin.H{"supported": true, "maxResults": scimMaxCount},
		"changePassword": gin.H{"supported": false},
		"sort":           gin.H{"supported": false},
		"etag":           gin.H{"supported": false},
		"authenticationSchemes": []gin.H{{
			"type":        "oauthbearertoken",
			"name":        "Bearer token",
			"description": "The value of SLASHDOCS_SCIM_TOKEN.",
			"primary":     true,
		}},
		"meta": gin.H{"resourceType": "ServiceProviderConfig", "location": h.deps.appOrigin + "/scim/v2/ServiceProviderConfig"},
	})
}

func (h handlers) scimResourceTypes(c *gin.Context) {
	user := gin.H{
		"schemas":  []string{scimSchemaResourceType},
		"id":       "User",
		"name":     "User",
		"endpoint": "/Users",
		"schema":   scimSchemaUser,
		"meta":     gin.H{"resourceType": "ResourceType", "location": h.deps.appOrigin + "/scim/v2/ResourceTypes/User"},
	}
	scimJSON(c, http.StatusOK, scimListResponse{
		Schemas: []string{scimSchemaListResponse}, TotalResults: 1, StartIndex: 1, ItemsPerPage: 1, Resources: []any{user},
	})
}

func (h handlers) scimListUsers(c *gin.Context) {
	filter, err := parseSCIMFilter(c.Query("filter"))
	if err != nil {
		scimError(c, http.StatusBadRequest, scimTypeInvalidFilter, err.Error())
		return
	}
	startIndex := 1
	if v, err := strconv.Atoi(c.Query("startIndex")); err == nil && v > 1 {
		startIndex = v
	}
	count := scimDefaultCount
	if v, err := strconv.Atoi(c.Query("count")); err == nil {
		count = min(max(v, 0), scimMaxCount)
	}
	limit := count
	if count == 0 {
		// A count of 0 asks only for totalResults.
		limit = 1
	}
	users, total, err := h.deps.repository.SCIMListUsers(c.Request.Context(), filter, startIndex-1, limit)
	if err != nil {
		h.scimInternalError(c, err)
		return
	}
	if count == 0 {
		users = nil
	}
	resources := make([]any, 0, len(users))
	for _, u := range users {
		resources = append(resources, h.scimResource(u))
	}
	scimJSON(c, http.StatusOK, scimListResponse{
		Schemas: []string{scimSchemaListResponse}, TotalResults: total, StartIndex: startIndex,
		ItemsPerPage: len(resources), Resources: resources,
	})
}

func (h handlers) scimGetUser(c *gin.Context) {
	u, err := h.deps.repository.SCIMGetUser(c.Request.Context(), c.Param("id"))
	if err != nil {
		h.scimRepositoryError(c, err)
		return
	}
	scimJSON(c, http.StatusOK, h.scimResource(u))
}

func (h handlers) scimCreateUser(c *gin.Context) {
	var req scimUserRequest
	if err := json.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		scimError(c, http.StatusBadRequest, scimTypeInvalidSyntax, "the body is not a SCIM user")
		return
	}
	in, err := req.input()
	if err != nil {
		h.scimRepositoryError(c, err)
		return
	}
	u, err := h.deps.repository.SCIMCreateUser(c.Request.Context(), in)
	if err != nil {
		h.scimRepositoryError(c, err)
		return
	}
	slog.InfoContext(c.Request.Context(), "scim provisioned user", slog.String("user_id", u.ID), slog.Bool("active", u.Active))
	c.Header("Location", h.scimLocation(u.ID))
	scimJSON(c, http.StatusCreated, h.scimResource(u))
}

func (h handlers) scimReplaceUser(c *gin.Context) {
	var req scimUserRequest
	if err := json.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		scimError(c, http.StatusBadRequest, scimTypeInvalidSyntax, "the body is not a SCIM user")
		return
	}
	in, err := req.input()
	if err != nil {
		h.scimRepositoryError(c, err)
		return
	}
	h.scimWriteUser(c, c.Param("id"), in)
}

func (h handlers) scimPatchUser(c *gin.Context) {
	var patch scimPatchRequest
	if err := json.NewDecoder(c.Request.Body).Decode(&patch); err != nil {
		scimError(c, http.StatusBadRequest, scimTypeInvalidSyntax, "the body is not a SCIM PatchOp")
		return
	}
	id := c.Param("id")
	current, err := h.deps.repository.SCIMGetUser(c.Request.Context(), id)
	if err != nil {
		h.scimRepositoryError(c, err)
		return
	}
	req := scimRequestFromUser(current)
	for _, op := range patch.Operations {
		if err := req.apply(op.Op, op.Path, op.Value); err != nil {
			h.scimRepositoryError(c, err)
			return
		}
	}
	in, err := req.input()
	if err != nil {
		h.scimRepositoryError(c, err)
		return
	}
	h.scimWriteUser(c, id, in)
}

func (h handlers) scimWriteUser(c *gin.Context, id string, in repo.SCIMUserInput) {
	u, err := h.deps.repository.SCIMReplaceUser(c.Request.Context(), id, in)
	if err != nil {
		h.scimRepositoryError(c, err)
		return
	}
	slog.InfoContext(c.Request.Context(), "scim updated user", slog.String("user_id", u.ID), slog.Bool("active", u.Active))
	scimJSON(c, http.StatusOK, h.scimResource(u))
}

func (h handlers) scimDeleteUser(c *gin.Context) {
	if err := h.deps.repository.SCIMDeleteUser(c.Request.Context(), c.Param("id")); err != nil {
		h.scimRepositoryError(c, err)
		return
	}
	slog.InfoContext(c.Request.Context(), "scim deleted user", slog.String("user_id", c.Param("id")))
	c.Status(http.StatusNoContent)
}

func (h handlers) scimResource(u repo.SCIMUser) scimUserResource {
	r := scimUserResource{
		Schemas:     []string{scimSchemaUser},
		ID:          u.ID,
		ExternalID:  u.ExternalID,
		UserName:    u.UserName,
		DisplayName: u.Name,
		Active:      u.Active,
		Meta: scimMeta{
			ResourceType: "User",
			Created:      u.CreatedAt.UTC().Format(scimTimeFormat),
			LastModified: u.UpdatedAt.UTC().Format(scimTimeFormat),
			Location:     h.scimLocation(u.ID),
		},
	}
	if u.Name != "" || u.GivenName != "" || u.FamilyName != "" {
		r.Name = &scimName{Formatted: u.Name, GivenName: u.GivenName, FamilyName: u.FamilyName}
	}
	if u.Email != "" {
		r.Emails = []scimEmail{{Value: u.Email, Type: "work", Primary: true}}
	}
	return r
}

func (h handlers) scimLocation(id string) string { return h.deps.appOrigin + scimUsersPath + id }

func (h handlers) scimRepositoryError(c *gin.Context, err error) {
	var reqErr *scimRequestError
	switch {
	case errors.As(err, &reqErr):
		scimError(c, http.StatusBadRequest, reqErr.scimType, reqErr.detail)
	case errors.Is(err, repo.ErrNotFound):
		scimError(c, http.StatusNotFound, "", "user not found")
	case errors.Is(err, repo.ErrConflict):
		scimError(c, http.StatusConflict, scimTypeUniqueness, "another user has this userName or email")
	default:
		h.scimInternalError(c, err)
	}
}

func (h handlers) scimInternalError(c *gin.Context, err error) {
	slog.ErrorContext(c.Request.Context(), "scim request failed", slog.Any("error", err))
	scimError(c, http.StatusInternalServerError, "", "internal error")
}

func scimError(c *gin.Context, status int, scimType, detail string) {
	body := gin.H{"schemas": []string{scimSchemaError}, "status": strconv.Itoa(status), "detail": detail}
	if scimType != "" {
		body["scimType"] = scimType
	}
	scimJSON(c, status, body)
}

func scimJSON(c *gin.Context, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		c.Status(http.StatusInternalServerError)
		return
	}
	c.Data(status, scimContentType, body)
}

func scimRequestFromUser(u repo.SCIMUser) scimUserRequest {
	active := scimBool(u.Active)
	req := scimUserRequest{
		ExternalID:  u.ExternalID,
		UserName:    u.UserName,
		Name:        scimName{Formatted: u.Name, GivenName: u.GivenName, FamilyName: u.FamilyName},
		DisplayName: u.Name,
		Active:      &active,
	}
	if u.Email != "" {
		req.Emails = []scimEmail{{Value: u.Email, Type: "work", Primary: true}}
	}
	return req
}

// input validates the request and turns it into the attributes that
// slashdocs stores.
func (r scimUserRequest) input() (repo.SCIMUserInput, error) {
	userName := strings.TrimSpace(r.UserName)
	if userName == "" {
		return repo.SCIMUserInput{}, &scimRequestError{scimTypeInvalidValue, "userName is required"}
	}
	email := r.primaryEmail()
	if email == "" && strings.Contains(userName, "@") {
		email = userName
	}
	if _, domain, ok := strings.Cut(email, "@"); !ok || domain == "" {
		return repo.SCIMUserInput{}, &scimRequestError{scimTypeInvalidValue, "a user needs an email address, in emails or as the userName"}
	}
	name := strings.TrimSpace(r.DisplayName)
	if name == "" {
		name = strings.TrimSpace(r.Name.Formatted)
	}
	if name == "" {
		name = strings.TrimSpace(strings.TrimSpace(r.Name.GivenName) + " " + strings.TrimSpace(r.Name.FamilyName))
	}
	active := true
	if r.Active != nil {
		active = bool(*r.Active)
	}
	return repo.SCIMUserInput{
		UserName:   userName,
		ExternalID: strings.TrimSpace(r.ExternalID),
		Email:      email,
		Name:       name,
		GivenName:  strings.TrimSpace(r.Name.GivenName),
		FamilyName: strings.TrimSpace(r.Name.FamilyName),
		Active:     active,
	}, nil
}

// primaryEmail returns the primary email, else the work email, else the
// first one.
func (r scimUserRequest) primaryEmail() string {
	for _, e := range r.Emails {
		if e.Primary && e.Value != "" {
			return strings.TrimSpace(e.Value)
		}
	}
	for _, e := range r.Emails {
		if strings.EqualFold(e.Type, "work") && e.Value != "" {
			return strings.TrimSpace(e.Value)
		}
	}
	for _, e := range r.Emails {
		if e.Value != "" {
			return strings.TrimSpace(e.Value)
		}
	}
	return ""
}

var scimEmailTypePath = regexp.MustCompile(`(?i)^emails\[type eq "([^"]+)"\]\.value$`)

// apply applies one PATCH operation. Okta sends a replace without a path
// whose value is an object of attributes. Entra ID sends one operation per
// attribute, with a path. Attributes that slashdocs does not store, such as
// those of the enterprise extension, are ignored, so an identity provider's
// default attribute mappings do not fail.
func (r *scimUserRequest) apply(op, path string, value json.RawMessage) error {
	switch strings.ToLower(op) {
	case "add", "replace":
		if path == "" {
			var attrs map[string]json.RawMessage
			if err := json.Unmarshal(value, &attrs); err != nil {
				return &scimRequestError{scimTypeInvalidSyntax, "a PATCH without a path needs an object value"}
			}
			for k, v := range attrs {
				if err := r.set(k, v); err != nil {
					return err
				}
			}
			return nil
		}
		return r.set(path, value)
	case "remove":
		return r.remove(path)
	default:
		return &scimRequestError{scimTypeInvalidSyntax, "unknown PATCH op " + strconv.Quote(op)}
	}
}

func (r *scimUserRequest) set(path string, value json.RawMessage) error {
	invalid := &scimRequestError{scimTypeInvalidValue, "invalid value for " + path}
	var s string
	switch p := strings.ToLower(path); {
	case p == "active":
		var b scimBool
		if err := json.Unmarshal(value, &b); err != nil {
			return invalid
		}
		r.Active = &b
		return nil
	case p == "emails":
		var emails []scimEmail
		if err := json.Unmarshal(value, &emails); err != nil {
			return invalid
		}
		r.Emails = emails
		return nil
	case p == "name":
		var n scimName
		if err := json.Unmarshal(value, &n); err != nil {
			return invalid
		}
		r.Name = n
		r.DisplayName = ""
		return nil
	case scimEmailTypePath.MatchString(path):
		if err := json.Unmarshal(value, &s); err != nil {
			return invalid
		}
		r.setEmailOfType(scimEmailTypePath.FindStringSubmatch(path)[1], s)
		return nil
	case p == "username", p == "externalid", p == "displayname",
		p == "name.givenname", p == "name.familyname", p == "name.formatted":
		if err := json.Unmarshal(value, &s); err != nil {
			return invalid
		}
		r.setString(p, s)
		return nil
	default:
		return nil
	}
}

func (r *scimUserRequest) setString(path, s string) {
	switch path {
	case "username":
		r.UserName = s
	case "externalid":
		r.ExternalID = s
	case "displayname":
		r.DisplayName = s
	case "name.givenname":
		r.Name.GivenName = s
		r.DisplayName = ""
		r.Name.Formatted = ""
	case "name.familyname":
		r.Name.FamilyName = s
		r.DisplayName = ""
		r.Name.Formatted = ""
	case "name.formatted":
		r.Name.Formatted = s
		r.DisplayName = ""
	}
}

func (r *scimUserRequest) setEmailOfType(emailType, value string) {
	for i := range r.Emails {
		if strings.EqualFold(r.Emails[i].Type, emailType) {
			r.Emails[i].Value = value
			return
		}
	}
	r.Emails = append(r.Emails, scimEmail{Value: value, Type: emailType, Primary: len(r.Emails) == 0})
}

func (r *scimUserRequest) remove(path string) error {
	switch strings.ToLower(path) {
	case "externalid":
		r.ExternalID = ""
	case "displayname":
		r.DisplayName = ""
	case "name.givenname":
		r.Name.GivenName = ""
		r.Name.Formatted = ""
	case "name.familyname":
		r.Name.FamilyName = ""
		r.Name.Formatted = ""
	case "username", "emails", "active":
		return &scimRequestError{scimTypeMutability, path + " cannot be removed"}
	case "":
		return &scimRequestError{scimTypeInvalidPath, "remove needs a path"}
	}
	return nil
}

var scimFilterPattern = regexp.MustCompile(`^\s*(\S+)\s+(?i:eq)\s+("(?:[^"\\]|\\.)*")\s*$`)

// parseSCIMFilter supports the filters that identity providers send to find
// a user: an eq on userName, externalId, id or the email.
func parseSCIMFilter(raw string) (repo.SCIMUserFilter, error) {
	var f repo.SCIMUserFilter
	if strings.TrimSpace(raw) == "" {
		return f, nil
	}
	m := scimFilterPattern.FindStringSubmatch(raw)
	if m == nil {
		return f, errors.New(`only filters of the form <attribute> eq "<value>" are supported`)
	}
	value, err := strconv.Unquote(m[2])
	if err != nil || value == "" {
		return f, errors.New("the filter value must be a non-empty string")
	}
	switch attr := strings.ToLower(m[1]); {
	case attr == "username":
		f.UserName = value
	case attr == "externalid":
		f.ExternalID = value
	case attr == "id":
		f.ID = value
	case attr == "emails.value", attr == "emails", scimEmailTypePath.MatchString(m[1]):
		f.Email = value
	default:
		return f, errors.New("filtering on " + m[1] + " is not supported")
	}
	return f, nil
}
