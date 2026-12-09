package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/labstack/echo/v4"
	"github.com/nspcc-dev/neofs-rest-gw/handlers/apiserver"
	middleware "github.com/oapi-codegen/echo-middleware"
	"go.uber.org/zap"
)

// maxJSONPayloadSize limits JSON bodies, the validator reads them into memory.
// The largest legitimate ones (eACL tables) are ~100 KiB.
const maxJSONPayloadSize = 1 << 20

// requestValidator checks API requests against the spec.
type requestValidator struct {
	log      *zap.Logger
	validate echo.MiddlewareFunc
	// routes are echo routes of the API, true for the ones with a JSON body.
	routes map[string]bool
}

func newRequestValidator(log *zap.Logger) (*requestValidator, error) {
	// Own instance, it is modified below.
	spec, err := apiserver.GetSpec()
	if err != nil {
		return nil, fmt.Errorf("get spec: %w", err)
	}

	// Handlers check tokens themselves.
	dropSecurityRequirements(spec)

	v := &requestValidator{
		log: log,
		// Object payloads must reach handlers unbuffered.
		routes: apiRoutes(spec),
	}
	v.validate = middleware.OapiRequestValidatorWithOptions(spec, &middleware.Options{
		// Spec servers are not the gateway's real addresses.
		DoNotValidateServers:  true,
		DiscardValidatedValue: true, // Handlers decode the body themselves.
		Options: openapi3filter.Options{
			SkipSettingDefaults: true,
		},
		ErrorHandler: v.reject,
	})

	return v, nil
}

// wrap is an echo middleware.
func (v *requestValidator) wrap(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		return v.check(c, next)
	}
}

// check calls next if the request conforms to the spec.
func (v *requestValidator) check(c echo.Context, next echo.HandlerFunc) error {
	r := c.Request()
	hasJSONBody, ok := v.routes[routeKey(r.Method, c.Path())]
	if !ok {
		// Docs, unknown routes and methods are left to echo.
		return next(c)
	}
	if hasJSONBody {
		// net/http closes the connection only for its own writer.
		r.Body = http.MaxBytesReader(c.Response().Writer, r.Body, maxJSONPayloadSize)
	}

	// Echo lets the last parameter span several segments, the validator's
	// router does not, so it gets them escaped and next the original path.
	rawPath := r.URL.RawPath
	defer func() { r.URL.RawPath = rawPath }()
	if p, ok := escapedRoutePath(c, rawPath != ""); ok {
		r.URL.RawPath = p
	}

	return v.validate(func(c echo.Context) error {
		r.URL.RawPath = rawPath
		return next(c)
	})(c)
}

// reject answers a non-conforming request with ErrorResponse.
func (v *requestValidator) reject(c echo.Context, err *echo.HTTPError) error {
	code := err.Code
	if _, ok := errors.AsType[*http.MaxBytesError](err.Internal); ok {
		code = http.StatusRequestEntityTooLarge
	}

	msg := http.StatusText(code)
	if m, ok := err.Message.(string); ok && m != "" {
		// Multi-errors dump the schema and the value after the first line.
		msg, _, _ = strings.Cut(m, "\n")
	}

	v.log.Debug("request validation failed",
		zap.String("method", c.Request().Method),
		zap.String("path", c.Request().URL.Path),
		zap.Int("code", code),
		zap.String("error", msg))

	return c.JSON(code, apiserver.ErrorResponse{
		Message: msg,
		Type:    apiserver.GW,
	})
}

// escapedRoutePath returns the request path with each parameter escaped as a
// single segment.
func escapedRoutePath(c echo.Context, escaped bool) (string, bool) {
	route := c.Path()
	if len(c.ParamNames()) == 0 || strings.Contains(route, "*") {
		return "", false
	}

	segments := strings.Split(route, "/")
	for i, s := range segments {
		name, ok := strings.CutPrefix(s, ":")
		if !ok {
			continue
		}
		v := c.Param(name)
		if escaped {
			if u, err := url.PathUnescape(v); err == nil {
				v = u
			}
		}
		segments[i] = url.PathEscape(v)
	}
	return strings.Join(segments, "/"), true
}

func dropSecurityRequirements(spec *openapi3.T) {
	spec.Security = nil
	for _, item := range spec.Paths.Map() {
		for _, op := range item.Operations() {
			op.Security = nil
		}
	}
}

// apiRoutes returns echo routes of the spec operations, true for the ones with
// a JSON body. Other bodies are removed from the spec.
func apiRoutes(spec *openapi3.T) map[string]bool {
	routes := make(map[string]bool)
	for path, item := range spec.Paths.Map() {
		for method, op := range item.Operations() {
			body := op.RequestBody
			hasJSONBody := body != nil && body.Value != nil && body.Value.GetMediaType(echo.MIMEApplicationJSON) != nil
			if !hasJSONBody {
				op.RequestBody = nil
			}
			routes[routeKey(method, echoPath(path))] = hasJSONBody
		}
	}
	return routes
}

func echoPath(path string) string {
	path = strings.NewReplacer("{", ":", "}", "").Replace(path)
	return baseURL + path
}

func routeKey(method, path string) string {
	return method + " " + path
}
