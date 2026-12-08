package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/nspcc-dev/neofs-rest-gw/handlers/apiserver"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// stubAPI records the handler called; not overridden ones panic.
type stubAPI struct {
	apiserver.ServerInterface

	called string
	body   []byte
	// As the handler sees them.
	reqBody io.ReadCloser
	path    string
}

func (s *stubAPI) handle(c echo.Context, name string) error {
	s.called = name
	s.reqBody = c.Request().Body
	s.path = c.Request().URL.EscapedPath()
	var err error
	if s.body, err = io.ReadAll(c.Request().Body); err != nil {
		return err
	}
	return c.NoContent(http.StatusOK)
}

func (s *stubAPI) UnsignedBearerToken(c echo.Context) error {
	return s.handle(c, "UnsignedBearerToken")
}

func (s *stubAPI) ListContainers(c echo.Context, _ apiserver.ListContainersParams) error {
	return s.handle(c, "ListContainers")
}

func (s *stubAPI) V2SearchObjects(c echo.Context, _ apiserver.ContainerId, _ apiserver.V2SearchObjectsParams) error {
	return s.handle(c, "V2SearchObjects")
}

func (s *stubAPI) PostContainer(c echo.Context, _ apiserver.PostContainerParams) error {
	return s.handle(c, "PostContainer")
}

func (s *stubAPI) PutContainerEACL(c echo.Context, _ apiserver.ContainerId) error {
	return s.handle(c, "PutContainerEACL")
}

func (s *stubAPI) GetContainerEACL(c echo.Context, _ apiserver.ContainerId) error {
	return s.handle(c, "GetContainerEACL")
}

func (s *stubAPI) PutContainerAttribute(c echo.Context, _ apiserver.ContainerId, _ apiserver.AttributeName) error {
	return s.handle(c, "PutContainerAttribute")
}

func (s *stubAPI) NewUploadContainerObject(c echo.Context, _ apiserver.ContainerId, _ apiserver.NewUploadContainerObjectParams) error {
	return s.handle(c, "NewUploadContainerObject")
}

func (s *stubAPI) NewOptionsUploadContainerObject(c echo.Context, _ apiserver.ContainerId, _ apiserver.NewOptionsUploadContainerObjectParams) error {
	return s.handle(c, "NewOptionsUploadContainerObject")
}

func (s *stubAPI) NewHeadByAttribute(c echo.Context, _ apiserver.ContainerId, _ apiserver.AttrKey, attrVal apiserver.AttrVal, _ apiserver.NewHeadByAttributeParams) error {
	return s.handle(c, "NewHeadByAttribute "+attrVal)
}

func (s *stubAPI) NewGetContainerObject(c echo.Context, _ apiserver.ContainerId, _ apiserver.ObjectId, _ apiserver.NewGetContainerObjectParams) error {
	return s.handle(c, "NewGetContainerObject")
}

type trackedBody struct {
	io.Reader
}

func (trackedBody) Close() error { return nil }

func TestRequestValidator(t *testing.T) {
	const (
		cnrID   = "5HZTn5qkRnmgSz9gSrw22CEdPPk6nQhkwf2Mgzyvkikv"
		objID   = "8N3o7Dtr6T1xteCt6eRwhpmJ7JhME58Hyu1dvaswuTDd"
		ownerID = "NbUgTSFvPmsRxmGeWpuuGeJUoRoi6PErcM"
	)

	var (
		bearerReq = `{"issuer":"` + ownerID + `","records":[{"action":"ALLOW","operation":"GET","filters":[],"targets":[{"role":"OTHERS"}]}]}`
		searchReq = `{"filters":[],"attributes":["FileName"]}`
		eaclReq   = func(action string) string {
			return `{"containerId":"` + cnrID + `","records":[{"action":"` + action + `","operation":"GET","filters":[],"targets":[{"role":"OTHERS"}]}]}`
		}
	)

	tcs := []struct {
		name    string
		method  string
		path    string
		ctype   string
		body    string
		headers map[string]string

		code    int
		handler string // Empty if the request must be rejected.
	}{
		{
			name: "valid JSON", method: http.MethodPost, path: "/v2/auth/bearer",
			ctype: echo.MIMEApplicationJSON, body: bearerReq,
			code: http.StatusOK, handler: "UnsignedBearerToken",
		},
		{
			name: "missing required field", method: http.MethodPost, path: "/v2/auth/bearer",
			ctype: echo.MIMEApplicationJSON, body: `{"records":[]}`,
			code: http.StatusBadRequest,
		},
		{
			name: "missing required body", method: http.MethodPost, path: "/v2/auth/bearer",
			ctype: echo.MIMEApplicationJSON,
			code:  http.StatusBadRequest,
		},
		{
			name: "malformed JSON", method: http.MethodPost, path: "/v2/auth/bearer",
			ctype: echo.MIMEApplicationJSON, body: `{"issuer":`,
			code: http.StatusBadRequest,
		},
		{
			name: "wrong content type", method: http.MethodPost, path: "/v2/auth/bearer",
			ctype: echo.MIMETextPlain, body: bearerReq,
			code: http.StatusBadRequest,
		},
		{
			name: "too large JSON", method: http.MethodPost, path: "/v2/auth/bearer",
			ctype: echo.MIMEApplicationJSON, body: `{"issuer":"` + strings.Repeat("a", maxJSONPayloadSize) + `"}`,
			code: http.StatusRequestEntityTooLarge,
		},
		{
			name: "missing required query", method: http.MethodGet, path: "/v1/containers",
			code: http.StatusBadRequest,
		},
		{
			name: "limit at max", method: http.MethodGet, path: "/v1/containers?ownerId=" + ownerID + "&limit=10000",
			code: http.StatusOK, handler: "ListContainers",
		},
		{
			name: "limit above max", method: http.MethodGet, path: "/v1/containers?ownerId=" + ownerID + "&limit=10001",
			code: http.StatusBadRequest,
		},
		{
			name: "limit below min", method: http.MethodGet, path: "/v1/containers?ownerId=" + ownerID + "&limit=0",
			code: http.StatusBadRequest,
		},
		{
			name: "limit not a number", method: http.MethodGet, path: "/v1/containers?ownerId=" + ownerID + "&limit=ten",
			code: http.StatusBadRequest,
		},
		{
			name: "search", method: http.MethodPost, path: "/v2/objects/" + cnrID + "/search?limit=1000",
			ctype: echo.MIMEApplicationJSON, body: searchReq,
			code: http.StatusOK, handler: "V2SearchObjects",
		},
		{
			name: "search without filters and attributes", method: http.MethodPost, path: "/v2/objects/" + cnrID + "/search",
			ctype: echo.MIMEApplicationJSON, body: `{}`,
			code: http.StatusOK, handler: "V2SearchObjects",
		},
		{
			name: "search filter without value", method: http.MethodPost, path: "/v2/objects/" + cnrID + "/search",
			ctype: echo.MIMEApplicationJSON, body: `{"filters":[{"key":"attr","match":"MatchNotPresent"}]}`,
			code: http.StatusOK, handler: "V2SearchObjects",
		},
		{
			name: "eACL filter without value", method: http.MethodPut, path: "/v1/containers/" + cnrID + "/eacl",
			ctype: echo.MIMEApplicationJSON,
			body:  `{"containerId":"` + cnrID + `","records":[{"action":"DENY","operation":"GET","filters":[{"headerType":"OBJECT","matchType":"NOT_PRESENT","key":"attr"}],"targets":[{"role":"OTHERS"}]}]}`,
			code:  http.StatusOK, handler: "PutContainerEACL",
		},
		{
			name: "search without body", method: http.MethodPost, path: "/v2/objects/" + cnrID + "/search",
			code: http.StatusOK, handler: "V2SearchObjects",
		},
		{
			name: "search filter without match", method: http.MethodPost, path: "/v2/objects/" + cnrID + "/search",
			ctype: echo.MIMEApplicationJSON, body: `{"filters":[{"key":"$Object:ROOT"}]}`,
			code: http.StatusOK, handler: "V2SearchObjects",
		},
		{
			name: "container without body", method: http.MethodPost, path: "/v1/containers",
			code: http.StatusOK, handler: "PostContainer",
		},
		{
			name: "eACL without container ID and filters", method: http.MethodPut, path: "/v1/containers/" + cnrID + "/eacl",
			ctype: echo.MIMEApplicationJSON, body: `{"records":[{"action":"DENY","operation":"GET","targets":[{"role":"OTHERS"}]}]}`,
			code: http.StatusOK, handler: "PutContainerEACL",
		},
		{
			name: "null instead of arrays", method: http.MethodPut, path: "/v1/containers/" + cnrID + "/eacl",
			ctype: echo.MIMEApplicationJSON,
			body:  `{"containerId":"","records":[{"action":"DENY","operation":"GET","filters":null,"targets":[{"role":"OTHERS","keys":null,"accounts":null}]},{"action":"DENY","operation":"GET","filters":[],"targets":null}]}`,
			code:  http.StatusOK, handler: "PutContainerEACL",
		},
		{
			name: "null eACL records", method: http.MethodPut, path: "/v1/containers/" + cnrID + "/eacl",
			ctype: echo.MIMEApplicationJSON, body: `{"containerId":"","records":null}`,
			code: http.StatusOK, handler: "PutContainerEACL",
		},
		{
			name: "null bearer fields", method: http.MethodPost, path: "/v2/auth/bearer",
			ctype: echo.MIMEApplicationJSON, body: `{"issuer":"` + ownerID + `","lifetime":null,"owner":null,"records":null}`,
			code: http.StatusOK, handler: "UnsignedBearerToken",
		},
		{
			name: "search filter with bad match", method: http.MethodPost, path: "/v2/objects/" + cnrID + "/search",
			ctype: echo.MIMEApplicationJSON, body: `{"filters":[{"key":"attr","match":"MatchAny"}]}`,
			code: http.StatusBadRequest,
		},
		{
			name: "search limit above max", method: http.MethodPost, path: "/v2/objects/" + cnrID + "/search?limit=1001",
			ctype: echo.MIMEApplicationJSON, body: searchReq,
			code: http.StatusBadRequest,
		},
		{
			name: "secured route without token", method: http.MethodPut, path: "/v1/containers/" + cnrID + "/eacl",
			ctype: echo.MIMEApplicationJSON, body: eaclReq("DENY"),
			code: http.StatusOK, handler: "PutContainerEACL",
		},
		{
			name: "secured read without token", method: http.MethodGet, path: "/v1/objects/" + cnrID + "/by_id/" + objID,
			code: http.StatusOK, handler: "NewGetContainerObject",
		},
		{
			name: "bad enum", method: http.MethodPut, path: "/v1/containers/" + cnrID + "/eacl",
			ctype: echo.MIMEApplicationJSON, body: eaclReq("MAYBE"),
			code: http.StatusBadRequest,
		},
		{
			name: "raw attribute value", method: http.MethodPut, path: "/v1/containers/" + cnrID + "/attributes/CORS",
			ctype: echo.MIMETextPlain, body: `not a JSON`,
			code: http.StatusOK, handler: "PutContainerAttribute",
		},
		{
			name: "multi-segment path parameter", method: http.MethodHead, path: "/v1/objects/" + cnrID + "/by_attribute/FilePath/dir/file%20name.txt",
			code: http.StatusOK, handler: "NewHeadByAttribute dir/file name.txt",
		},
		{
			name: "escaped slash in path parameter", method: http.MethodHead, path: "/v1/objects/" + cnrID + "/by_attribute/FilePath/dir%2Ffile.txt",
			code: http.StatusOK, handler: "NewHeadByAttribute dir/file.txt",
		},
		{
			name: "empty path parameter", method: http.MethodGet, path: "/v1/containers//eacl",
			code: http.StatusNotFound,
		},
		{
			name: "CORS preflight", method: http.MethodOptions, path: "/v1/objects/" + cnrID + "?walletConnect=true",
			headers: map[string]string{
				"Origin":                         "https://example.com",
				"Access-Control-Request-Method":  http.MethodPost,
				"Access-Control-Request-Headers": "Authorization, Content-Type, X-Attributes",
			},
			code: http.StatusOK, handler: "NewOptionsUploadContainerObject",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			api := new(stubAPI)
			e, err := newEcho(zap.NewNop(), api)
			require.NoError(t, err)

			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			if tc.ctype != "" {
				req.Header.Set(echo.HeaderContentType, tc.ctype)
			}
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			path := req.URL.EscapedPath()
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)

			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			require.Equal(t, tc.handler, api.called)
			if tc.handler != "" {
				require.Equal(t, tc.body, string(api.body))
				require.Equal(t, path, api.path)
				return
			}

			require.Equal(t, echo.MIMEApplicationJSON, rec.Header().Get(echo.HeaderContentType))
			var resp apiserver.ErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			require.Equal(t, apiserver.GW, resp.Type)
			require.NotEmpty(t, resp.Message)
			require.NotContains(t, resp.Message, "\n")
		})
	}

	t.Run("object upload is not buffered", func(t *testing.T) {
		for _, ctype := range []string{echo.MIMEOctetStream, echo.MIMETextPlain, ""} {
			api := new(stubAPI)
			e, err := newEcho(zap.NewNop(), api)
			require.NoError(t, err)

			payload := bytes.Repeat([]byte{0xff, 0x00}, maxJSONPayloadSize)
			body := trackedBody{bytes.NewReader(payload)}
			req := httptest.NewRequest(http.MethodPost, "/v1/objects/"+cnrID, nil)
			req.Body = body
			if ctype != "" {
				req.Header.Set(echo.HeaderContentType, ctype)
			}
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Equal(t, "NewUploadContainerObject", api.called)
			require.Equal(t, body, api.reqBody)
			require.Equal(t, payload, api.body)
		}
	})
}

func TestEchoNonAPIRoutes(t *testing.T) {
	e, err := newEcho(zap.NewNop(), new(stubAPI))
	require.NoError(t, err)

	for _, tc := range []struct {
		method, path string
		code         int
		allow        string
	}{
		{http.MethodGet, "/", http.StatusTemporaryRedirect, ""},
		{http.MethodHead, "/", http.StatusTemporaryRedirect, ""},
		{http.MethodGet, swaggerURL, http.StatusOK, ""},
		{http.MethodHead, swaggerURL, http.StatusOK, ""},
		{http.MethodGet, docsURL, http.StatusMovedPermanently, ""},
		{http.MethodHead, docsURL, http.StatusMovedPermanently, ""},
		{http.MethodGet, docsURL + "/", http.StatusOK, ""},
		{http.MethodGet, docsURL + "/index.html", http.StatusOK, ""},
		{http.MethodGet, "/v1/unknown", http.StatusNotFound, ""},
		{http.MethodPost, "/", http.StatusMethodNotAllowed, "OPTIONS, GET, HEAD"},
		{http.MethodDelete, "/v1/network-info", http.StatusMethodNotAllowed, "OPTIONS, GET"},
	} {
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		require.Equal(t, tc.code, rec.Code, "%s %s", tc.method, tc.path)
		require.Equal(t, tc.allow, rec.Header().Get(echo.HeaderAllow), "%s %s", tc.method, tc.path)
	}
}
