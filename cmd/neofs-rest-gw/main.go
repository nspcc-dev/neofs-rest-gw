package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os/signal"
	"syscall"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/labstack/echo/v4"
	"github.com/nspcc-dev/neofs-rest-gw/handlers/apiserver"
	"github.com/nspcc-dev/neofs-rest-gw/static/docs"
	"go.uber.org/zap"
)

const (
	docsURL     = baseURL + "/docs"
	swaggerURL  = docsURL + "/swagger.json"
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

var (
	swaggerPayload []byte
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)

	v := config()
	logger := newLogger(v)
	zap.ReplaceGlobals(logger)
	validateConfig(v, logger)

	neofsAPI, err := newNeofsAPI(ctx, logger, v)
	if err != nil {
		logger.Fatal("init neofs", zap.Error(err))
	}

	serverCfg := serverConfig(v)

	swagger, err := apiserver.GetSpec()
	if err != nil {
		logger.Fatal("get swagger definition", zap.Error(err))
	}

	e, err := newEcho(logger, neofsAPI)
	if err != nil {
		logger.Fatal("init http server", zap.Error(err))
	}

	var serverURL string
	servers := make(openapi3.Servers, len(serverCfg.Endpoints))
	for i, endpointInfo := range serverCfg.Endpoints {
		if endpointInfo.ExternalAddress != "" {
			serverURL = fmt.Sprintf("%s%s", endpointInfo.ExternalAddress, baseURL)
		} else {
			scheme := getScheme(endpointInfo.TLS.Enabled)
			serverURL = fmt.Sprintf("%s://%s%s", scheme, endpointInfo.Address, baseURL)
			logger.Info("Endpoint with missing external-address",
				zap.String("address", endpointInfo.Address),
				zap.String("set external-address", serverURL))
		}
		servers[i] = &openapi3.Server{
			URL: serverURL,
		}

		if endpointInfo.TLS.Enabled {
			e.TLSServer.ReadTimeout = endpointInfo.ReadTimeout
			e.TLSServer.WriteTimeout = endpointInfo.WriteTimeout
			e.TLSServer.IdleTimeout = endpointInfo.KeepAlive

			if endpointInfo.TLS.CertCAFile != "" {
				ca, err := loadCA(endpointInfo.TLS.CertCAFile)
				if err != nil {
					logger.Fatal("reading server certificate", zap.Error(err))
				}
				e.TLSServer.TLSConfig = &tls.Config{ClientCAs: ca}
			}
		}
	}
	swagger.Servers = servers

	swaggerPayload, err = swagger.MarshalJSON()
	if err != nil {
		logger.Fatal("swagger marshal", zap.Error(err))
	}

	neofsAPI.RunServices()

	for i := range serverCfg.Endpoints {
		go func(i int) {
			endpointInfo := serverCfg.Endpoints[i]
			logger.Info("starting server", zap.String("address", endpointInfo.Address))

			if endpointInfo.TLS.Enabled {
				if err = e.StartTLS(endpointInfo.Address, endpointInfo.TLS.CertFile, endpointInfo.TLS.KeyFile); err != nil {
					if !errors.Is(err, http.ErrServerClosed) {
						logger.Fatal("start https", zap.Error(err))
					}
					cancel()
				}
			} else {
				if err = e.Start(endpointInfo.Address); err != nil {
					if !errors.Is(err, http.ErrServerClosed) {
						logger.Fatal("start http", zap.Error(err))
					}
					cancel()
				}
			}
		}(i)
	}

	go neofsAPI.StartCallback()

	<-ctx.Done()
	neofsAPI.StopServices()
	if err = e.Shutdown(ctx); err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		logger.Fatal("shutdown http and https", zap.Error(err))
	}
}

// newEcho creates the HTTP server; only API routes are validated.
func newEcho(log *zap.Logger, api apiserver.ServerInterface) (*echo.Echo, error) {
	validator, err := newRequestValidator(log)
	if err != nil {
		return nil, fmt.Errorf("request validator: %w", err)
	}

	e := echo.New()
	e.HideBanner = true
	e.StaticFS(docsURL, docs.FS)
	e.Add(http.MethodHead, docsURL+"*", echo.StaticDirectoryHandler(docs.FS, false))

	e.GET(swaggerURL, swaggerDocHandler)
	e.HEAD(swaggerURL, swaggerDocHandler)

	e.GET("/", redirectHandler)
	e.HEAD("/", redirectHandler)

	e.Use(validator.wrap)
	apiserver.RegisterHandlersWithBaseURL(e, api, baseURL)

	return e, nil
}

func swaggerDocHandler(c echo.Context) error {
	return c.JSONBlob(http.StatusOK, swaggerPayload)
}

func redirectHandler(c echo.Context) error {
	return c.Redirect(http.StatusTemporaryRedirect, docsURL)
}

func getScheme(tlsEnabled bool) string {
	if tlsEnabled {
		return schemeHTTPS
	}
	return schemeHTTP
}
