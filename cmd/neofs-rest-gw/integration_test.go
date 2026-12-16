package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	container2 "github.com/moby/moby/api/types/container"
	"github.com/nspcc-dev/neo-go/pkg/crypto/keys"
	"github.com/nspcc-dev/neofs-rest-gw/handlers"
	"github.com/nspcc-dev/neofs-rest-gw/handlers/apiserver"
	"github.com/nspcc-dev/neofs-rest-gw/internal/util"
	"github.com/nspcc-dev/neofs-sdk-go/bearer"
	"github.com/nspcc-dev/neofs-sdk-go/client"
	"github.com/nspcc-dev/neofs-sdk-go/container"
	"github.com/nspcc-dev/neofs-sdk-go/container/acl"
	cid "github.com/nspcc-dev/neofs-sdk-go/container/id"
	neofscrypto "github.com/nspcc-dev/neofs-sdk-go/crypto"
	neofsecdsa "github.com/nspcc-dev/neofs-sdk-go/crypto/ecdsa"
	"github.com/nspcc-dev/neofs-sdk-go/eacl"
	"github.com/nspcc-dev/neofs-sdk-go/netmap"
	"github.com/nspcc-dev/neofs-sdk-go/object"
	oid "github.com/nspcc-dev/neofs-sdk-go/object/id"
	"github.com/nspcc-dev/neofs-sdk-go/object/slicer"
	"github.com/nspcc-dev/neofs-sdk-go/pool"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
	"github.com/nspcc-dev/neofs-sdk-go/user"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/log"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	devenvPrivateKey  = "1dd37fba80fec4e6a6f13fd708d8dcb3b29def768017052f6c930fa1c5d90bbb"
	testListenAddress = "localhost:8082"
	testHost          = "http://" + testListenAddress
	testContainerNode = "localhost:8080"
	testLocalNode     = "s01.neofs.devenv:8080"
	containerName     = "test-container"

	walletConnectQuery = "walletConnect"
	fullBearerQuery    = "fullBearer"
	// XBearerSignature header contains base64 encoded signature of the token body.
	XBearerSignature = "X-Bearer-Signature"
	// XBearerSignatureKey header contains hex encoded public key that corresponds the signature of the token body.
	XBearerSignatureKey = "X-Bearer-Signature-Key"
	xNonce              = "nonce"

	neofsBearerToken = "NeoFS-Bearer-Token"

	// tests configuration.
	useWalletConnect    = true
	useLocalEnvironment = false

	sessionLockSize = 32
)

type (
	dockerImage struct {
		image   string
		version string
	}

	errorResponse struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
)

func TestIntegration(t *testing.T) {
	ctx := context.Background()
	key, err := keys.NewPrivateKeyFromHex(devenvPrivateKey)
	require.NoError(t, err)

	if useLocalEnvironment {
		runLocalTests(ctx, t, key)
	} else {
		runTestInContainer(ctx, t, key)
	}
}

func runLocalTests(ctx context.Context, t *testing.T, key *keys.PrivateKey) {
	t.Run("local", func(t *testing.T) { runTests(ctx, t, key, testLocalNode) })
}

func runTestInContainer(rootCtx context.Context, t *testing.T, key *keys.PrivateKey) {
	versions := []dockerImage{
		{image: "nspccdev/neofs-aio", version: "latest"},
	}

	for _, version := range versions {
		image := fmt.Sprintf("%s:%s", version.image, version.version)

		t.Run(image, func(t *testing.T) {
			ctx, cancel := context.WithCancel(rootCtx)
			aioContainer := createDockerContainer(ctx, t, image, version.version)

			runTests(ctx, t, key, testContainerNode)

			err := aioContainer.Terminate(ctx)
			require.NoError(t, err)
			cancel()
			<-ctx.Done()
		})
	}
}

func runTests(ctx context.Context, t *testing.T, key *keys.PrivateKey, node string) {
	cancel := runServer(ctx, t, node)
	defer cancel()

	signer := user.NewAutoIDSignerRFC6979(key.PrivateKey)
	sessionV2Signer := user.NewAutoIDSigner(key.PrivateKey)
	owner := signer.UserID()

	clientPool := getPool(ctx, t, key, node)
	cnrID := createContainer(ctx, t, clientPool, owner, containerName, signer)
	restrictByEACL(ctx, t, clientPool, cnrID, signer)

	t.Run("rest gate metadata", func(t *testing.T) { gateMetadata(ctx, t) })
	t.Run("rest auth bearer v2", func(t *testing.T) { v2AuthBearer(ctx, t) })
	t.Run("rest auth session token v2", func(t *testing.T) { v2AuthSessionToken(ctx, t) })

	t.Run("rest post container session v2", func(t *testing.T) {
		restContainerPostSessionTokenV2(ctx, t, clientPool, sessionV2Signer)
	})
	t.Run("rest post container with eacl session v2", func(t *testing.T) {
		restContainerPostEACLSessionTokenV2(ctx, t, clientPool, sessionV2Signer)
	})
	t.Run("rest post container placement policies", func(t *testing.T) {
		restContainerPostPlacementPolicies(ctx, t, sessionV2Signer)
	})
	t.Run("rest get container", func(t *testing.T) { restContainerGet(ctx, t, owner, cnrID) })
	t.Run("rest delete container session v2", func(t *testing.T) { restContainerDeleteSessionV2(ctx, t, clientPool, owner, signer, sessionV2Signer) })
	t.Run("rest put container eacl session v2", func(t *testing.T) { restContainerEACLPutSessionV2(ctx, t, clientPool, owner, signer, sessionV2Signer) })
	t.Run("rest get container eacl", func(t *testing.T) { restContainerEACLGet(ctx, t, clientPool, cnrID) })
	t.Run("rest list containers", func(t *testing.T) { restContainerList(ctx, t, clientPool, owner, cnrID) })

	t.Run("rest delete object", func(t *testing.T) { restObjectDelete(ctx, t, clientPool, &owner, cnrID, signer) })
	t.Run("rest delete object session v2", func(t *testing.T) {
		restObjectDeleteSessionV2(ctx, t, clientPool, &owner, cnrID, signer, sessionV2Signer)
	})
	t.Run("rest search objects v2", func(t *testing.T) { restObjectsSearchV2(ctx, t, clientPool, &owner, cnrID, signer) })
	t.Run("rest search objects v2 session v2", func(t *testing.T) {
		restObjectsSearchV2SessionV2(ctx, t, clientPool, &owner, cnrID, signer, sessionV2Signer)
	})
	t.Run("rest search objects v2 cursor and limit", func(t *testing.T) { restObjectsSearchV2CursorAndLimit(ctx, t, clientPool, &owner, signer) })
	t.Run("rest search objects v2 filters", func(t *testing.T) { restObjectsSearchV2Filters(ctx, t, clientPool, &owner, signer) })

	t.Run("rest balance", func(t *testing.T) { restBalance(ctx, t) })

	t.Run("rest new upload object", func(t *testing.T) { restNewObjectUpload(ctx, t, clientPool, cnrID, signer) })
	t.Run("rest new upload object session v2", func(t *testing.T) {
		restNewObjectUploadSessionTokenV2(ctx, t, clientPool, cnrID, sessionV2Signer, false)
	})
	t.Run("rest new upload object session v2 and bearer", func(t *testing.T) {
		restNewObjectUploadSessionTokenV2(ctx, t, clientPool, cnrID, sessionV2Signer, true)
	})
	t.Run("rest new upload object payload shapes", func(t *testing.T) {
		restNewObjectUploadPayloadShapes(ctx, t, clientPool, cnrID, signer)
	})
	t.Run("rest new upload object expiration epoch", func(t *testing.T) {
		restNewObjectUploadExpirationEpoch(ctx, t, cnrID)
	})
	t.Run("rest new upload object expiration time", func(t *testing.T) {
		restNewObjectUploadExpirationTime(ctx, t, clientPool, cnrID, signer)
	})
	t.Run("rest new upload object with bearer in cookie", func(t *testing.T) { restNewObjectUploadCookie(ctx, t, clientPool, cnrID, signer) })
	t.Run("rest new upload object with wallet connect", func(t *testing.T) { restNewObjectUploadWC(ctx, t, clientPool, cnrID, signer) })
	t.Run("rest new head object", func(t *testing.T) { restNewObjectHead(ctx, t, clientPool, &owner, cnrID, signer, false) })
	t.Run("rest new head object session v2", func(t *testing.T) { restNewObjectHeadSessionV2(ctx, t, clientPool, cnrID, signer, sessionV2Signer) })
	t.Run("rest share object to account with session v2 and bearer", func(t *testing.T) {
		restShareObjectToAccountWithBearerAndSessionV2(ctx, t, clientPool, cnrID, signer)
	})
	t.Run("rest new head object with wallet connect", func(t *testing.T) { restNewObjectHead(ctx, t, clientPool, &owner, cnrID, signer, true) })
	t.Run("rest new head by attribute", func(t *testing.T) { restNewObjectHeadByAttribute(ctx, t, clientPool, &owner, cnrID, signer, false) })
	t.Run("rest new head by attribute session v2", func(t *testing.T) {
		restNewObjectHeadByAttributeSessionV2(ctx, t, clientPool, cnrID, signer, sessionV2Signer)
	})
	t.Run("rest new head by attribute with wallet connect", func(t *testing.T) { restNewObjectHeadByAttribute(ctx, t, clientPool, &owner, cnrID, signer, true) })
	t.Run("rest new get by attribute", func(t *testing.T) {
		restNewObjectGetByAttribute(ctx, t, clientPool, &owner, cnrID, signer, false, false)
	})
	t.Run("rest new get by attribute session v2", func(t *testing.T) {
		restNewObjectGetByAttributeSessionV2(ctx, t, clientPool, cnrID, signer, sessionV2Signer)
	})
	t.Run("rest new get by attribute with wallet connect", func(t *testing.T) {
		restNewObjectGetByAttribute(ctx, t, clientPool, &owner, cnrID, signer, true, false)
	})
	t.Run("rest new get by attribute with range", func(t *testing.T) {
		restNewObjectGetByAttribute(ctx, t, clientPool, &owner, cnrID, signer, false, true)
	})
	t.Run("rest new get object ranges", func(t *testing.T) {
		restNewObjectGetRanges(ctx, t, clientPool, &owner, cnrID, signer)
	})
	t.Run("rest set container attribute", func(t *testing.T) {
		restSetContainerAttribute(ctx, t, clientPool, signer, sessionV2Signer)
	})
}

func createDockerContainer(ctx context.Context, t *testing.T, image, version string) testcontainers.Container {
	req := testcontainers.ContainerRequest{
		Image:      image,
		WaitingFor: wait.NewLogStrategy("aio container started").WithStartupTimeout(2 * time.Minute),
		Name:       "restgw-aio-test-" + version,
		HostConfigModifier: func(hostConfig *container2.HostConfig) {
			hostConfig.NetworkMode = "host"
		},
	}
	aioC, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
		Logger:           log.TestLogger(t),
	})
	require.NoError(t, err)

	return aioC
}

func runServer(ctx context.Context, t *testing.T, node string) context.CancelFunc {
	cancelCtx, cancel := context.WithCancel(ctx)

	v := getDefaultConfig(node)
	l := newLogger(v)

	neofsAPI, err := newNeofsAPI(cancelCtx, l, v)
	require.NoError(t, err)

	e, err := newEcho(l, neofsAPI)
	require.NoError(t, err)

	go func() {
		err := e.Start(testListenAddress)
		require.ErrorIs(t, err, http.ErrServerClosed)
	}()

	return func() {
		cancel()
		err := e.Shutdown(cancelCtx)
		require.NoError(t, err)
	}
}

func defaultHTTPClient() *http.Client {
	return &http.Client{Timeout: 60 * time.Second}
}

func getDefaultConfig(node string) *viper.Viper {
	v := config()
	v.SetDefault(cfgPeers+".0.address", node)
	v.SetDefault(cfgPeers+".0.weight", 1)
	v.SetDefault(cfgPeers+".0.priority", 1)
	v.SetDefault(cfgServerSection+cmdListenAddress, testListenAddress)
	v.SetDefault(cfgServerSection+cfgEndpointWriteTimeout, 60*time.Second)

	return v
}

func getPool(ctx context.Context, t *testing.T, key *keys.PrivateKey, node string) *pool.Pool {
	var prm pool.InitParameters
	prm.AddNode(pool.NewNodeParam(1, node, 1))
	prm.SetSigner(user.NewAutoIDSignerRFC6979(key.PrivateKey))
	prm.SetHealthcheckTimeout(5 * time.Second)
	prm.SetNodeDialTimeout(5 * time.Second)

	clientPool, err := pool.NewPool(prm)
	require.NoError(t, err)
	err = clientPool.Dial(ctx)
	require.NoError(t, err)

	return clientPool
}

func getRestrictBearerRecords() []apiserver.Record {
	return []apiserver.Record{
		formRestrictRecord(apiserver.GET),
		formRestrictRecord(apiserver.HEAD),
		formRestrictRecord(apiserver.PUT),
		formRestrictRecord(apiserver.DELETE),
		formRestrictRecord(apiserver.SEARCH),
	}
}

func formRestrictRecord(op apiserver.Operation) apiserver.Record {
	oth := apiserver.OTHERS

	return apiserver.Record{
		Operation: op,
		Action:    apiserver.DENY,
		Filters:   []apiserver.Filter{},
		Targets: []apiserver.Target{{
			Role: &oth,
			Keys: []string{},
		}}}
}

func formAllowRecord(op apiserver.Operation) apiserver.Record {
	oth := apiserver.OTHERS

	return apiserver.Record{
		Operation: op,
		Action:    apiserver.ALLOW,
		Filters:   []apiserver.Filter{},
		Targets: []apiserver.Target{{
			Role: &oth,
			Keys: []string{},
		}}}
}

func v2AuthBearer(ctx context.Context, t *testing.T) {
	var (
		gateUserID = gateMetadataID(ctx, t)
		owner      = gateUserID.String()
		oth        = apiserver.OTHERS
	)

	r := apiserver.FormBearerRequest{
		Owner: &owner,
		Records: []apiserver.Record{{
			Operation: apiserver.PUT,
			Action:    apiserver.ALLOW,
			Filters:   []apiserver.Filter{},
			Targets: []apiserver.Target{{
				Role: &oth,
			}},
		}},
	}

	httpClient := defaultHTTPClient()
	bt := makeV2AuthBearerRequest(ctx, t, r, httpClient)

	r2 := apiserver.CompleteUnsignedBearerTokenRequest{
		Key:       bt.Key,
		Signature: bt.Signature,
		Token:     bt.Token,
		Scheme:    apiserver.SHA512,
	}

	bts, err := json.Marshal(r2)
	require.NoError(t, err)

	request, err := http.NewRequest(http.MethodPost, testHost+"/v2/auth/bearer/complete", bytes.NewReader(bts))
	require.NoError(t, err)
	request.Header.Add("Content-Type", "application/json")

	var resp apiserver.BinaryBearer
	doRequest(t, httpClient, request, http.StatusOK, &resp)

	tokenBts, err := base64.StdEncoding.DecodeString(resp.Token)
	require.NoError(t, err)

	var bToken bearer.Token
	require.NoError(t, bToken.Unmarshal(tokenBts))
	require.True(t, bToken.VerifySignature())

	require.Len(t, bToken.EACLTable().Records(), 1)
	actualRecord := bToken.EACLTable().Records()[0]
	require.Equal(t, eacl.OperationPut, actualRecord.Operation())
	require.Equal(t, eacl.ActionAllow, actualRecord.Action())
	require.Empty(t, actualRecord.Filters())
	require.Len(t, actualRecord.Targets(), 1)
	actualTarget := actualRecord.Targets()[0]
	require.Empty(t, actualTarget.Accounts())
	require.Equal(t, eacl.RoleOthers, actualTarget.Role())
}

func restObjectDelete(ctx context.Context, t *testing.T, p *pool.Pool, owner *user.ID, cnrID cid.ID, signer user.Signer) {
	objID := createObject(ctx, t, p, owner, cnrID, nil, []byte("some content"), signer)
	oth := apiserver.OTHERS

	records := []apiserver.Record{{
		Operation: apiserver.DELETE,
		Action:    apiserver.ALLOW,
		Filters:   []apiserver.Filter{},
		Targets: []apiserver.Target{{
			Role: &oth,
			Keys: []string{},
		}},
	}, {
		Operation: apiserver.HEAD,
		Action:    apiserver.ALLOW,
		Filters:   []apiserver.Filter{},
		Targets: []apiserver.Target{{
			Role: &oth,
			Keys: []string{},
		}},
	}}
	records = append(records, getRestrictBearerRecords()...)

	httpClient := defaultHTTPClient()
	bearerToken := makeAuthTokenRequest(ctx, t, records, httpClient, false)

	query := make(url.Values)
	query.Add(walletConnectQuery, strconv.FormatBool(useWalletConnect))

	request, err := http.NewRequest(http.MethodDelete, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/"+objID.EncodeToString()+"?"+query.Encode(), nil)
	require.NoError(t, err)
	prepareCommonHeaders(request.Header, bearerToken)

	resp := &apiserver.SuccessResponse{}
	doRequest(t, httpClient, request, http.StatusOK, resp)
	require.True(t, resp.Success)

	var prm client.PrmObjectHead

	_, err = p.ObjectHead(ctx, cnrID, objID, signer, prm)
	require.Error(t, err)
}

func restObjectDeleteSessionV2(ctx context.Context, t *testing.T, p *pool.Pool, owner *user.ID, cnrID cid.ID, signer, signerForToken user.Signer) {
	var (
		ownerID    = signer.UserID()
		gateUserID = gateMetadataID(ctx, t)
		objID      = createObject(ctx, t, p, owner, cnrID, nil, []byte(randomString()), signer)
	)

	tokenRequest := apiserver.SessionTokenV2Request{
		Contexts: []apiserver.TokenContext{{ContainerID: cnrID.String(), Verbs: []apiserver.TokenVerb{"OBJECT_DELETE"}}},
		Issuer:   ownerID.String(),
		Targets:  []string{gateUserID.String()},
	}

	httpClient := defaultHTTPClient()
	signedToken := getSignedSessionToken(ctx, t, tokenRequest, httpClient, signerForToken)

	request, err := http.NewRequest(http.MethodDelete, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/"+objID.EncodeToString(), nil)
	require.NoError(t, err)
	prepareSessionV2Headers(request.Header, signedToken)

	resp := &apiserver.SuccessResponse{}
	doRequest(t, httpClient, request, http.StatusOK, resp)
	require.True(t, resp.Success)

	var prm client.PrmObjectHead

	_, err = p.ObjectHead(ctx, cnrID, objID, signer, prm)
	require.Error(t, err)
}

func restObjectsSearchV2(ctx context.Context, t *testing.T, p *pool.Pool, owner *user.ID, cnrID cid.ID, signer user.Signer) {
	var (
		userKey, userValue = strconv.FormatInt(time.Now().UnixNano(), 16), strconv.FormatInt(time.Now().UnixNano(), 16)
		objectName         = strconv.FormatInt(time.Now().UnixNano(), 16)
		filePath           = "path/to/object/" + objectName

		// Cyrillic attribute key and value to ensure non-ASCII attributes are stored,
		// searchable and returned correctly.
		cyrillicKey   = "Кириллица"
		cyrillicValue = "Значение-" + strconv.FormatInt(time.Now().UnixNano(), 16)

		headers = map[string]string{
			object.AttributeFileName: objectName,
			object.AttributeFilePath: filePath,
			userKey:                  userValue,
			cyrillicKey:              cyrillicValue,
			xNonce:                   strconv.FormatInt(time.Now().UnixNano(), 10),
		}
	)

	objID := createObject(ctx, t, p, owner, cnrID, headers, []byte("some content"), signer)
	// Objects created in the same timestamp, with identical attributes have the same ID. Make each object unique.
	headers[xNonce] = strconv.FormatInt(time.Now().UnixNano(), 10)
	objID2 := createObject(ctx, t, p, owner, cnrID, headers, []byte("some content"), signer)

	idsGroup := []string{objID.EncodeToString(), objID2.EncodeToString()}

	headers[userKey] = "dummy"
	_ = createObject(ctx, t, p, owner, cnrID, headers, []byte("some content"), signer)

	oth := apiserver.OTHERS

	records := []apiserver.Record{
		{
			Operation: apiserver.SEARCH,
			Action:    apiserver.ALLOW,
			Filters:   []apiserver.Filter{},
			Targets:   []apiserver.Target{{Role: &oth, Keys: []string{}}},
		},
		{
			Operation: apiserver.HEAD,
			Action:    apiserver.ALLOW,
			Filters:   []apiserver.Filter{},
			Targets:   []apiserver.Target{{Role: &oth, Keys: []string{}}},
		},
		{
			Operation: apiserver.GET,
			Action:    apiserver.ALLOW,
			Filters:   []apiserver.Filter{},
			Targets:   []apiserver.Target{{Role: &oth, Keys: []string{}}},
		},
	}
	records = append(records, getRestrictBearerRecords()...)

	httpClient := defaultHTTPClient()
	bearerToken := makeAuthTokenRequest(ctx, t, records, httpClient, false)

	search := &apiserver.SearchRequest{
		Filters: []apiserver.SearchFilter{
			{
				Key:   userKey,
				Match: apiserver.MatchStringEqual,
				Value: userValue,
			},
		},
		Attributes: []string{object.AttributeFileName, object.AttributeFilePath, cyrillicKey},
	}

	body, err := json.Marshal(search)
	require.NoError(t, err)

	var nextCursor string

	query := make(url.Values)
	query.Add(walletConnectQuery, strconv.FormatBool(useWalletConnect))
	query.Add("limit", "1")

	t.Run("check first object", func(t *testing.T) {
		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)
		nextCursor = resp.Cursor

		require.NotEmpty(t, nextCursor)
		require.Len(t, resp.Objects, 1)

		objBaseInfo := resp.Objects[0]
		require.Contains(t, idsGroup, objBaseInfo.ObjectId)
		require.Equal(t, userValue, objBaseInfo.Attributes[userKey])
		require.Equal(t, objectName, objBaseInfo.Attributes[object.AttributeFileName])
		require.Equal(t, filePath, objBaseInfo.Attributes[object.AttributeFilePath])
		require.Equal(t, cyrillicValue, objBaseInfo.Attributes[cyrillicKey])
	})

	t.Run("check second object", func(t *testing.T) {
		query.Add("cursor", nextCursor)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)

		require.Empty(t, resp.Cursor)
		require.Len(t, resp.Objects, 1)

		objBaseInfo := resp.Objects[0]
		require.Contains(t, idsGroup, objBaseInfo.ObjectId)
		require.Equal(t, userValue, objBaseInfo.Attributes[userKey])
		require.Equal(t, objectName, objBaseInfo.Attributes[object.AttributeFileName])
		require.Equal(t, filePath, objBaseInfo.Attributes[object.AttributeFilePath])
		require.Equal(t, cyrillicValue, objBaseInfo.Attributes[cyrillicKey])
	})

	t.Run("search by cyrillic attribute", func(t *testing.T) {
		cyrillicSearch := &apiserver.SearchRequest{
			Filters: []apiserver.SearchFilter{
				{
					Key:   cyrillicKey,
					Match: apiserver.MatchStringEqual,
					Value: cyrillicValue,
				},
			},
			Attributes: []string{cyrillicKey},
		}
		body, err = json.Marshal(cyrillicSearch)
		require.NoError(t, err)

		query = make(url.Values)
		query.Add(walletConnectQuery, strconv.FormatBool(useWalletConnect))

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)

		// All three objects created above carry the same unique Cyrillic value.
		require.Len(t, resp.Objects, 3)
		for _, objBaseInfo := range resp.Objects {
			require.Equal(t, cyrillicValue, objBaseInfo.Attributes[cyrillicKey])
		}
	})

	t.Run("returning attribute limit", func(t *testing.T) {
		limitedSearch := &apiserver.SearchRequest{
			Filters: []apiserver.SearchFilter{
				{
					Key:   userKey,
					Match: apiserver.MatchStringEqual,
					Value: userValue,
				},
			},
			Attributes: []string{"a", "a", "a", "a", "a", "a", "a", "a"},
		}
		limitedBody, err := json.Marshal(limitedSearch)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search", bytes.NewReader(limitedBody))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusBadRequest, resp)
	})
}

func restObjectsSearchV2SessionV2(ctx context.Context, t *testing.T, p *pool.Pool, owner *user.ID, cnrID cid.ID, signer, signerForToken user.Signer) {
	var (
		userKey, userValue = randomString(), randomString()
		objectName         = randomString()
		filePath           = "path/to/object/" + objectName

		headers = map[string]string{
			object.AttributeFileName: objectName,
			object.AttributeFilePath: filePath,
			userKey:                  userValue,
			xNonce:                   strconv.FormatInt(time.Now().UnixNano(), 10),
		}
	)

	objID := createObject(ctx, t, p, owner, cnrID, headers, []byte(randomString()), signer)
	// Objects created in the same timestamp, with identical attributes have the same ID. Make each object unique.
	headers[xNonce] = strconv.FormatInt(time.Now().UnixNano(), 10)
	objID2 := createObject(ctx, t, p, owner, cnrID, headers, []byte(randomString()), signer)

	idsGroup := []string{objID.EncodeToString(), objID2.EncodeToString()}

	headers[userKey] = "dummy"
	_ = createObject(ctx, t, p, owner, cnrID, headers, []byte(randomString()), signer)

	var (
		ownerID    = signer.UserID()
		gateUserID = gateMetadataID(ctx, t)
	)

	tokenRequest := apiserver.SessionTokenV2Request{
		Contexts: []apiserver.TokenContext{{ContainerID: cnrID.String(), Verbs: []apiserver.TokenVerb{"OBJECT_SEARCH"}}},
		Issuer:   ownerID.String(),
		Targets:  []string{gateUserID.String()},
	}

	httpClient := defaultHTTPClient()
	signedToken := getSignedSessionToken(ctx, t, tokenRequest, httpClient, signerForToken)

	search := &apiserver.SearchRequest{
		Filters: []apiserver.SearchFilter{
			{
				Key:   userKey,
				Match: apiserver.MatchStringEqual,
				Value: userValue,
			},
		},
		Attributes: []string{object.AttributeFileName, object.AttributeFilePath},
	}

	body, err := json.Marshal(search)
	require.NoError(t, err)

	var nextCursor string

	query := make(url.Values)
	query.Add("limit", "1")

	t.Run("check first object", func(t *testing.T) {
		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareSessionV2Headers(request.Header, signedToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)
		nextCursor = resp.Cursor

		require.NotEmpty(t, nextCursor)
		require.Len(t, resp.Objects, 1)

		objBaseInfo := resp.Objects[0]
		require.Contains(t, idsGroup, objBaseInfo.ObjectId)
		require.Equal(t, userValue, objBaseInfo.Attributes[userKey])
		require.Equal(t, objectName, objBaseInfo.Attributes[object.AttributeFileName])
		require.Equal(t, filePath, objBaseInfo.Attributes[object.AttributeFilePath])
	})

	t.Run("check second object", func(t *testing.T) {
		query.Add("cursor", nextCursor)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareSessionV2Headers(request.Header, signedToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)

		require.Empty(t, resp.Cursor)
		require.Len(t, resp.Objects, 1)

		objBaseInfo := resp.Objects[0]
		require.Contains(t, idsGroup, objBaseInfo.ObjectId)
		require.Equal(t, userValue, objBaseInfo.Attributes[userKey])
		require.Equal(t, objectName, objBaseInfo.Attributes[object.AttributeFileName])
		require.Equal(t, filePath, objBaseInfo.Attributes[object.AttributeFilePath])
	})

	t.Run("returning attribute limit", func(t *testing.T) {
		limitedSearch := &apiserver.SearchRequest{
			Filters: []apiserver.SearchFilter{
				{
					Key:   userKey,
					Match: apiserver.MatchStringEqual,
					Value: userValue,
				},
			},
			Attributes: []string{"a", "a", "a", "a", "a", "a", "a", "a"},
		}
		limitedBody, err := json.Marshal(limitedSearch)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search", bytes.NewReader(limitedBody))
		require.NoError(t, err)
		prepareSessionV2Headers(request.Header, signedToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusBadRequest, resp)
	})
}

func restObjectsSearchV2CursorAndLimit(ctx context.Context, t *testing.T, p *pool.Pool, owner *user.ID, signer user.Signer) {
	var (
		cnrID     = createContainer(ctx, t, p, *owner, strconv.FormatInt(time.Now().UnixNano(), 16), signer)
		fileNames = []string{"888.jpg", "IMG_1123.jpeg", "cat.jpg", "errfwre.jpg"}
	)

	restrictByEACL(ctx, t, p, cnrID, signer)

	for _, name := range fileNames {
		headers := map[string]string{
			object.AttributeFileName: name,
			object.AttributeFilePath: "path/to/object/" + name,
		}

		createObject(ctx, t, p, owner, cnrID, headers, []byte("some content"), signer)
	}

	oth := apiserver.OTHERS

	records := []apiserver.Record{
		{
			Operation: apiserver.SEARCH,
			Action:    apiserver.ALLOW,
			Filters:   []apiserver.Filter{},
			Targets:   []apiserver.Target{{Role: &oth, Keys: []string{}}},
		},
		{
			Operation: apiserver.HEAD,
			Action:    apiserver.ALLOW,
			Filters:   []apiserver.Filter{},
			Targets:   []apiserver.Target{{Role: &oth, Keys: []string{}}},
		},
		{
			Operation: apiserver.GET,
			Action:    apiserver.ALLOW,
			Filters:   []apiserver.Filter{},
			Targets:   []apiserver.Target{{Role: &oth, Keys: []string{}}},
		},
	}
	records = append(records, getRestrictBearerRecords()...)

	httpClient := defaultHTTPClient()
	bearerToken := makeAuthTokenRequest(ctx, t, records, httpClient, false)

	search := &apiserver.SearchRequest{
		Filters: []apiserver.SearchFilter{
			{
				Key:   object.AttributeFileName,
				Match: apiserver.MatchCommonPrefix,
				Value: "",
			},
		},
		Attributes: []string{object.AttributeFileName, object.AttributeFilePath},
	}

	body, err := json.Marshal(search)
	require.NoError(t, err)

	var nextCursor string

	for i, name := range fileNames {
		t.Run("limit 1, step="+strconv.Itoa(i), func(t *testing.T) {
			query := make(url.Values)
			query.Add(walletConnectQuery, strconv.FormatBool(useWalletConnect))
			query.Add("limit", "1")
			if i > 0 {
				query.Add("cursor", nextCursor)
			}

			request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
			require.NoError(t, err)
			prepareCommonHeaders(request.Header, bearerToken)

			resp := &apiserver.ObjectListV2{}
			doRequest(t, httpClient, request, http.StatusOK, resp)
			nextCursor = resp.Cursor

			if i < len(fileNames)-1 {
				require.NotEmpty(t, nextCursor)
			} else {
				require.Empty(t, nextCursor)
			}

			require.Len(t, resp.Objects, 1)
			require.Equal(t, name, resp.Objects[0].Attributes[object.AttributeFileName])
		})
	}

	for i := range 2 {
		t.Run("limit 3, step="+strconv.Itoa(i), func(t *testing.T) {
			query := make(url.Values)
			query.Add(walletConnectQuery, strconv.FormatBool(useWalletConnect))
			query.Add("limit", "3")
			if i > 0 {
				query.Add("cursor", nextCursor)
			}

			request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
			require.NoError(t, err)
			prepareCommonHeaders(request.Header, bearerToken)

			resp := &apiserver.ObjectListV2{}
			doRequest(t, httpClient, request, http.StatusOK, resp)
			nextCursor = resp.Cursor

			if i == 0 {
				require.NotEmpty(t, nextCursor)
				require.Len(t, resp.Objects, 3)
			} else {
				require.Empty(t, nextCursor)
				require.Len(t, resp.Objects, 1)
			}
		})
	}
}

func restObjectsSearchV2Filters(ctx context.Context, t *testing.T, p *pool.Pool, owner *user.ID, signer user.Signer) {
	var (
		cnrName         = strconv.FormatInt(time.Now().UnixNano(), 16)
		customAttribute = strconv.FormatInt(time.Now().UnixNano(), 16)
		fileName        = strconv.FormatInt(time.Now().UnixNano(), 16)

		headerList = []map[string]string{
			{
				object.AttributeFileName: fileName,
				customAttribute:          "0",
				xNonce:                   strconv.FormatInt(time.Now().UnixNano(), 10),
			},
			{
				object.AttributeFileName: fileName,
				customAttribute:          "1",
				xNonce:                   strconv.FormatInt(time.Now().UnixNano(), 10),
			},
			{
				object.AttributeFileName: fileName,
				customAttribute:          "2",
				xNonce:                   strconv.FormatInt(time.Now().UnixNano(), 10),
			},
			{
				object.AttributeFileName: fileName,
				customAttribute:          "3",
				xNonce:                   strconv.FormatInt(time.Now().UnixNano(), 10),
			},
			{
				object.AttributeFileName: strconv.FormatInt(time.Now().UnixNano(), 16),
				customAttribute:          "4",
				xNonce:                   strconv.FormatInt(time.Now().UnixNano(), 10),
			},
		}

		cnrID = createContainer(ctx, t, p, *owner, cnrName, signer)
	)

	for _, headers := range headerList {
		createObject(ctx, t, p, owner, cnrID, headers, []byte("some content"), signer)
	}

	oth := apiserver.OTHERS

	records := []apiserver.Record{
		{
			Operation: apiserver.SEARCH,
			Action:    apiserver.ALLOW,
			Filters:   []apiserver.Filter{},
			Targets:   []apiserver.Target{{Role: &oth, Keys: []string{}}},
		},
		{
			Operation: apiserver.HEAD,
			Action:    apiserver.ALLOW,
			Filters:   []apiserver.Filter{},
			Targets:   []apiserver.Target{{Role: &oth, Keys: []string{}}},
		},
		{
			Operation: apiserver.GET,
			Action:    apiserver.ALLOW,
			Filters:   []apiserver.Filter{},
			Targets:   []apiserver.Target{{Role: &oth, Keys: []string{}}},
		},
	}
	records = append(records, getRestrictBearerRecords()...)

	httpClient := defaultHTTPClient()
	bearerToken := makeAuthTokenRequest(ctx, t, records, httpClient, false)

	query := make(url.Values)
	query.Add(walletConnectQuery, strconv.FormatBool(useWalletConnect))

	t.Run("search MatchStringEqual", func(t *testing.T) {
		search := &apiserver.SearchRequest{
			Filters: []apiserver.SearchFilter{
				{
					Key:   object.AttributeFileName,
					Match: apiserver.MatchStringEqual,
					Value: fileName,
				},
			},
		}

		body, err := json.Marshal(search)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)
		require.Len(t, resp.Objects, 4)
	})

	t.Run("search MatchNotPresent", func(t *testing.T) {
		search := &apiserver.SearchRequest{
			Filters: []apiserver.SearchFilter{
				{
					Key:   object.AttributeFileName,
					Match: apiserver.MatchStringNotEqual,
					Value: fileName,
				},
			},
		}

		body, err := json.Marshal(search)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)
		require.Len(t, resp.Objects, 1)
	})

	t.Run("search MatchNotPresent", func(t *testing.T) {
		search := &apiserver.SearchRequest{
			Filters: []apiserver.SearchFilter{
				{
					Key:   object.AttributeFilePath,
					Match: apiserver.MatchNotPresent,
				},
			},
		}

		body, err := json.Marshal(search)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)
		require.Len(t, resp.Objects, len(headerList))
	})

	t.Run("search MatchCommonPrefix", func(t *testing.T) {
		search := &apiserver.SearchRequest{
			Filters: []apiserver.SearchFilter{
				{
					Key:   object.AttributeFileName,
					Match: apiserver.MatchCommonPrefix,
					Value: fileName,
				},
			},
		}

		body, err := json.Marshal(search)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)
		require.Len(t, resp.Objects, 4)
	})

	t.Run("search MatchNumGT", func(t *testing.T) {
		search := &apiserver.SearchRequest{
			Filters: []apiserver.SearchFilter{
				{
					Key:   customAttribute,
					Match: apiserver.MatchNumGT,
					Value: "0",
				},
			},
		}

		body, err := json.Marshal(search)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)
		require.Len(t, resp.Objects, len(headerList)-1)
	})

	t.Run("search MatchNumGE", func(t *testing.T) {
		search := &apiserver.SearchRequest{
			Filters: []apiserver.SearchFilter{
				{
					Key:   customAttribute,
					Match: apiserver.MatchNumGE,
					Value: "0",
				},
			},
		}

		body, err := json.Marshal(search)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)
		require.Len(t, resp.Objects, len(headerList))
	})

	t.Run("search MatchNumLT", func(t *testing.T) {
		search := &apiserver.SearchRequest{
			Filters: []apiserver.SearchFilter{
				{
					Key:   customAttribute,
					Match: apiserver.MatchNumLT,
					Value: "1",
				},
			},
		}

		body, err := json.Marshal(search)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)
		require.Len(t, resp.Objects, 1)
	})

	t.Run("search MatchNumLE", func(t *testing.T) {
		search := &apiserver.SearchRequest{
			Filters: []apiserver.SearchFilter{
				{
					Key:   customAttribute,
					Match: apiserver.MatchNumLE,
					Value: "1",
				},
			},
		}

		body, err := json.Marshal(search)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)
		require.Len(t, resp.Objects, 2)
	})

	t.Run("search MatchNumLE invalid numeric filter", func(t *testing.T) {
		search := &apiserver.SearchRequest{
			Filters: []apiserver.SearchFilter{
				{
					Key:   customAttribute,
					Match: apiserver.MatchNumLE,
					Value: "1a",
				},
			},
		}

		body, err := json.Marshal(search)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusBadRequest, resp)
	})

	t.Run("search without filters", func(t *testing.T) {
		var search apiserver.SearchRequest

		body, err := json.Marshal(search)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodPost, testHost+"/v2/objects/"+cnrID.EncodeToString()+"/search?"+query.Encode(), bytes.NewReader(body))
		require.NoError(t, err)
		prepareCommonHeaders(request.Header, bearerToken)

		resp := &apiserver.ObjectListV2{}
		doRequest(t, httpClient, request, http.StatusOK, resp)
		require.Greater(t, len(resp.Objects), 0)
	})
}

func doRequest(t *testing.T, httpClient *http.Client, request *http.Request, expectedCode int, model any) (http.Header, []byte) {
	resp, err := httpClient.Do(request)
	require.NoError(t, err)
	defer func() {
		err := resp.Body.Close()
		require.NoError(t, err)
	}()
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	require.Equal(t, expectedCode, resp.StatusCode, "resp: %s", respBody)

	if model == nil {
		return resp.Header, respBody
	}

	err = json.Unmarshal(respBody, model)
	require.NoError(t, err)
	return resp.Header, respBody
}

func decodeXAttributes(t *testing.T, headerValue string) map[string]string {
	decoded, err := base64.StdEncoding.DecodeString(headerValue)
	require.NoError(t, err)

	var attrs map[string]string
	require.NoError(t, json.Unmarshal(decoded, &attrs))

	return attrs
}

func restContainerGet(ctx context.Context, t *testing.T, owner user.ID, cnrID cid.ID) {
	httpClient := &http.Client{Timeout: 5 * time.Second}
	request, err := http.NewRequest(http.MethodGet, testHost+"/v1/containers/"+cnrID.EncodeToString(), nil)
	require.NoError(t, err)
	request = request.WithContext(ctx)

	cnrInfo := &apiserver.ContainerInfo{}
	doRequest(t, httpClient, request, http.StatusOK, cnrInfo)

	require.Equal(t, cnrID.EncodeToString(), cnrInfo.ContainerId)
	require.Equal(t, owner.EncodeToString(), cnrInfo.OwnerId)
	require.Equal(t, containerName, cnrInfo.ContainerName)
	require.NotEmpty(t, cnrInfo.Version)
}

func restContainerDeleteSessionV2(ctx context.Context, t *testing.T, clientPool *pool.Pool, owner user.ID, signer, signerForToken user.Signer) {
	var (
		ownerID    = signer.UserID()
		gateUserID = gateMetadataID(ctx, t)
		cnrID      = createContainer(ctx, t, clientPool, owner, randomString(), signer)
	)

	tokenRequest := apiserver.SessionTokenV2Request{
		Contexts: []apiserver.TokenContext{{Verbs: []apiserver.TokenVerb{"CONTAINER_DELETE"}}},
		Issuer:   ownerID.String(),
		Targets:  []string{gateUserID.String()},
	}

	httpClient := defaultHTTPClient()
	signedToken := getSignedSessionToken(ctx, t, tokenRequest, httpClient, signerForToken)

	request, err := http.NewRequest(http.MethodDelete, testHost+"/v1/containers/"+cnrID.EncodeToString(), nil)
	require.NoError(t, err)
	request = request.WithContext(ctx)
	prepareSessionV2Headers(request.Header, signedToken)

	resp := &apiserver.SuccessResponse{}
	doRequest(t, httpClient, request, http.StatusOK, resp)
	require.True(t, resp.Success)

	_, err = clientPool.ContainerGet(ctx, cnrID, client.PrmContainerGet{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not found")
}

func restContainerEACLPutSessionV2(ctx context.Context, t *testing.T, clientPool *pool.Pool, owner user.ID, signer, signerForToken user.Signer) {
	cnrID := createContainer(ctx, t, clientPool, owner, randomString(), signer)
	var (
		ownerID    = signer.UserID()
		gateUserID = gateMetadataID(ctx, t)
	)

	tokenRequest := apiserver.SessionTokenV2Request{
		Contexts: []apiserver.TokenContext{{ContainerID: cnrID.String(), Verbs: []apiserver.TokenVerb{"CONTAINER_SET_EACL"}}},
		Issuer:   ownerID.String(),
		Targets:  []string{gateUserID.String()},
	}

	httpClient := defaultHTTPClient()
	signedToken := getSignedSessionToken(ctx, t, tokenRequest, httpClient, signerForToken)
	oth := apiserver.OTHERS

	t.Run("eacl", func(t *testing.T) {
		req := apiserver.Eacl{
			Records: []apiserver.Record{{
				Action:    apiserver.DENY,
				Filters:   []apiserver.Filter{},
				Operation: apiserver.DELETE,
				Targets: []apiserver.Target{{
					Keys: []string{"031a6c6fbbdf02ca351745fa86b9ba5a9452d785ac4f7fc2b7548ca2a46c4fcf4a"},
					Role: &oth,
				}},
			}},
		}

		setAndCheckEACL(ctx, t, clientPool, req, httpClient, cnrID, signedToken)
	})

	t.Run("target accounts", func(t *testing.T) {
		newKey, err := keys.NewPrivateKey()
		require.NoError(t, err)

		s := user.NewAutoIDSignerRFC6979(newKey.PrivateKey)

		req := apiserver.Eacl{
			Records: []apiserver.Record{{
				Action:    apiserver.ALLOW,
				Filters:   []apiserver.Filter{},
				Operation: apiserver.DELETE,
				Targets: []apiserver.Target{{
					Accounts: []string{s.UserID().String()},
				}},
			}},
		}

		body, err := json.Marshal(&req)
		require.NoError(t, err)

		resp := &apiserver.SuccessResponse{}
		doSetEACLRequestSessionV2(ctx, t, httpClient, cnrID, signedToken, body, http.StatusOK, resp)
		require.True(t, resp.Success)

		table, err := clientPool.ContainerEACL(ctx, cnrID, client.PrmContainerEACL{})
		require.NoError(t, err)

		expectedTable, err := util.ToNativeTable(req.Records)
		require.NoError(t, err)
		expectedTable.SetCID(cnrID)

		require.Equal(t, expectedTable.Marshal(), table.Marshal())
	})

	t.Run("target role others", func(t *testing.T) {
		req := apiserver.Eacl{
			Records: []apiserver.Record{{
				Action:    apiserver.ALLOW,
				Filters:   []apiserver.Filter{},
				Operation: apiserver.DELETE,
				Targets: []apiserver.Target{{
					Role: &oth,
				}},
			}},
		}

		body, err := json.Marshal(&req)
		require.NoError(t, err)

		resp := &apiserver.SuccessResponse{}
		doSetEACLRequestSessionV2(ctx, t, httpClient, cnrID, signedToken, body, http.StatusOK, resp)
		require.True(t, resp.Success)

		table, err := clientPool.ContainerEACL(ctx, cnrID, client.PrmContainerEACL{})
		require.NoError(t, err)

		expectedTable, err := util.ToNativeTable(req.Records)
		require.NoError(t, err)
		expectedTable.SetCID(cnrID)

		require.Equal(t, expectedTable.Marshal(), table.Marshal())
	})

	t.Run("filters", func(t *testing.T) {
		t.Run("STRING_EQUAL", func(t *testing.T) {
			req := apiserver.Eacl{
				Records: []apiserver.Record{{
					Action: apiserver.DENY,
					Filters: []apiserver.Filter{
						{HeaderType: "OBJECT", Key: "MyKey", MatchType: apiserver.STRINGEQUAL, Value: "MyValue"},
					},
					Operation: apiserver.DELETE,
					Targets: []apiserver.Target{{
						Keys: []string{"031a6c6fbbdf02ca351745fa86b9ba5a9452d785ac4f7fc2b7548ca2a46c4fcf4a"},
						Role: &oth,
					}},
				}},
			}

			setAndCheckEACL(ctx, t, clientPool, req, httpClient, cnrID, signedToken)
		})

		t.Run("STRING_NOT_EQUAL", func(t *testing.T) {
			req := apiserver.Eacl{
				Records: []apiserver.Record{{
					Action: apiserver.DENY,
					Filters: []apiserver.Filter{
						{HeaderType: "OBJECT", Key: "MyKey", MatchType: apiserver.STRINGNOTEQUAL, Value: "MyValue"},
					},
					Operation: apiserver.DELETE,
					Targets: []apiserver.Target{{
						Keys: []string{"031a6c6fbbdf02ca351745fa86b9ba5a9452d785ac4f7fc2b7548ca2a46c4fcf4a"},
						Role: &oth,
					}},
				}},
			}

			setAndCheckEACL(ctx, t, clientPool, req, httpClient, cnrID, signedToken)
		})

		t.Run("NOT_PRESENT", func(t *testing.T) {
			req := apiserver.Eacl{
				Records: []apiserver.Record{{
					Action: apiserver.DENY,
					Filters: []apiserver.Filter{
						{HeaderType: "OBJECT", Key: "MyKey", MatchType: apiserver.NOTPRESENT},
					},
					Operation: apiserver.DELETE,
					Targets: []apiserver.Target{{
						Keys: []string{"031a6c6fbbdf02ca351745fa86b9ba5a9452d785ac4f7fc2b7548ca2a46c4fcf4a"},
						Role: &oth,
					}},
				}},
			}

			setAndCheckEACL(ctx, t, clientPool, req, httpClient, cnrID, signedToken)
		})

		t.Run("NUM_LE", func(t *testing.T) {
			req := apiserver.Eacl{
				Records: []apiserver.Record{{
					Action: apiserver.DENY,
					Filters: []apiserver.Filter{
						{HeaderType: "OBJECT", Key: "MyKey", MatchType: apiserver.NUMLE, Value: "123"},
					},
					Operation: apiserver.DELETE,
					Targets: []apiserver.Target{{
						Keys: []string{"031a6c6fbbdf02ca351745fa86b9ba5a9452d785ac4f7fc2b7548ca2a46c4fcf4a"},
						Role: &oth,
					}},
				}},
			}

			setAndCheckEACL(ctx, t, clientPool, req, httpClient, cnrID, signedToken)
		})

		t.Run("NUM_LT", func(t *testing.T) {
			req := apiserver.Eacl{
				Records: []apiserver.Record{{
					Action: apiserver.DENY,
					Filters: []apiserver.Filter{
						{HeaderType: "OBJECT", Key: "MyKey", MatchType: apiserver.NUMLT, Value: "123"},
					},
					Operation: apiserver.DELETE,
					Targets: []apiserver.Target{{
						Keys: []string{"031a6c6fbbdf02ca351745fa86b9ba5a9452d785ac4f7fc2b7548ca2a46c4fcf4a"},
						Role: &oth,
					}},
				}},
			}

			setAndCheckEACL(ctx, t, clientPool, req, httpClient, cnrID, signedToken)
		})

		t.Run("NUM_GT", func(t *testing.T) {
			req := apiserver.Eacl{
				Records: []apiserver.Record{{
					Action: apiserver.DENY,
					Filters: []apiserver.Filter{
						{HeaderType: "OBJECT", Key: "MyKey", MatchType: apiserver.NUMGT, Value: "123"},
					},
					Operation: apiserver.DELETE,
					Targets: []apiserver.Target{{
						Keys: []string{"031a6c6fbbdf02ca351745fa86b9ba5a9452d785ac4f7fc2b7548ca2a46c4fcf4a"},
						Role: &oth,
					}},
				}},
			}

			setAndCheckEACL(ctx, t, clientPool, req, httpClient, cnrID, signedToken)
		})

		t.Run("NUM_GE", func(t *testing.T) {
			req := apiserver.Eacl{
				Records: []apiserver.Record{{
					Action: apiserver.DENY,
					Filters: []apiserver.Filter{
						{HeaderType: "OBJECT", Key: "MyKey", MatchType: apiserver.NUMGE, Value: "123"},
					},
					Operation: apiserver.DELETE,
					Targets: []apiserver.Target{{
						Keys: []string{"031a6c6fbbdf02ca351745fa86b9ba5a9452d785ac4f7fc2b7548ca2a46c4fcf4a"},
						Role: &oth,
					}},
				}},
			}

			setAndCheckEACL(ctx, t, clientPool, req, httpClient, cnrID, signedToken)
		})

		t.Run("INVALID", func(t *testing.T) {
			req := apiserver.Eacl{
				Records: []apiserver.Record{{
					Action: apiserver.DENY,
					Filters: []apiserver.Filter{
						{HeaderType: "OBJECT", Key: "MyKey", MatchType: "INVALID", Value: "123"},
					},
					Operation: apiserver.DELETE,
					Targets: []apiserver.Target{{
						Keys: []string{"031a6c6fbbdf02ca351745fa86b9ba5a9452d785ac4f7fc2b7548ca2a46c4fcf4a"},
					}},
				}},
			}

			setAndCheckEACLError(ctx, t, http.StatusBadRequest, "value is not one of the allowed values", req, httpClient, cnrID, signedToken)
		})

		t.Run("Empty key", func(t *testing.T) {
			req := apiserver.Eacl{
				Records: []apiserver.Record{{
					Action: apiserver.DENY,
					Filters: []apiserver.Filter{
						{HeaderType: "OBJECT", Key: "", MatchType: apiserver.NUMGE, Value: "123"},
					},
					Operation: apiserver.DELETE,
					Targets: []apiserver.Target{{
						Keys: []string{"031a6c6fbbdf02ca351745fa86b9ba5a9452d785ac4f7fc2b7548ca2a46c4fcf4a"},
					}},
				}},
			}

			setAndCheckEACLError(ctx, t, http.StatusBadRequest, "invalid filter: empty key", req, httpClient, cnrID, signedToken)
		})

		t.Run("Invalid number", func(t *testing.T) {
			req := apiserver.Eacl{
				Records: []apiserver.Record{{
					Action: apiserver.DENY,
					Filters: []apiserver.Filter{
						{HeaderType: "OBJECT", Key: "MyKey", MatchType: apiserver.NUMGE, Value: "123a"},
					},
					Operation: apiserver.DELETE,
					Targets: []apiserver.Target{{
						Keys: []string{"031a6c6fbbdf02ca351745fa86b9ba5a9452d785ac4f7fc2b7548ca2a46c4fcf4a"},
					}},
				}},
			}

			setAndCheckEACLError(ctx, t, http.StatusBadRequest, "is not a valid numeric value", req, httpClient, cnrID, signedToken)
		})
	})
}

func setAndCheckEACLError(ctx context.Context, t *testing.T, statusCode int, errorMessage string, req apiserver.Eacl, httpClient *http.Client, cnrID cid.ID, signedToken string) {
	body, err := json.Marshal(&req)
	require.NoError(t, err)

	resp := &apiserver.SuccessResponse{}
	pl := doSetEACLRequestSessionV2(ctx, t, httpClient, cnrID, signedToken, body, statusCode, resp)
	if errorMessage != "" {
		require.Contains(t, pl.Message, errorMessage)
	}
}

func setAndCheckEACL(ctx context.Context, t *testing.T, clientPool *pool.Pool, req apiserver.Eacl, httpClient *http.Client, cnrID cid.ID, signedToken string) {
	body, err := json.Marshal(&req)
	require.NoError(t, err)

	resp := &apiserver.SuccessResponse{}
	doSetEACLRequestSessionV2(ctx, t, httpClient, cnrID, signedToken, body, http.StatusOK, resp)
	require.True(t, resp.Success)

	table, err := clientPool.ContainerEACL(ctx, cnrID, client.PrmContainerEACL{})
	require.NoError(t, err)

	expectedTable, err := util.ToNativeTable(req.Records)
	require.NoError(t, err)
	expectedTable.SetCID(cnrID)

	require.Equal(t, expectedTable.Marshal(), table.Marshal())
}

func doSetEACLRequestSessionV2(ctx context.Context, t *testing.T, httpClient *http.Client, cnrID cid.ID, signedToken string, body []byte, status int, model any) errorResponse {
	request, err := http.NewRequest(http.MethodPut, testHost+"/v1/containers/"+cnrID.EncodeToString()+"/eacl", bytes.NewReader(body))
	require.NoError(t, err)
	request = request.WithContext(ctx)
	prepareSessionV2Headers(request.Header, signedToken)

	_, payload := doRequest(t, httpClient, request, status, model)

	var er errorResponse
	err = json.Unmarshal(payload, &er)
	require.NoError(t, err)

	return er
}

func restContainerEACLGet(ctx context.Context, t *testing.T, p *pool.Pool, cnrID cid.ID) {
	expectedTable, err := p.ContainerEACL(ctx, cnrID, client.PrmContainerEACL{})
	require.NoError(t, err)

	httpClient := &http.Client{Timeout: 60 * time.Second}

	request, err := http.NewRequest(http.MethodGet, testHost+"/v1/containers/"+cnrID.EncodeToString()+"/eacl", nil)
	require.NoError(t, err)
	request = request.WithContext(ctx)

	responseTable := &apiserver.Eacl{}
	doRequest(t, httpClient, request, http.StatusOK, responseTable)

	require.Equal(t, cnrID.EncodeToString(), responseTable.ContainerId) //nolint:staticcheck // Returned until removed.

	actualTable, err := util.ToNativeTable(responseTable.Records)
	require.NoError(t, err)
	actualTable.SetCID(cnrID)

	require.Equal(t, expectedTable.Marshal(), actualTable.Marshal())
}

func restContainerList(ctx context.Context, t *testing.T, p *pool.Pool, owner user.ID, cnrID cid.ID) {
	var prm client.PrmContainerList
	ids, err := p.ContainerList(ctx, owner, prm)
	require.NoError(t, err)

	httpClient := defaultHTTPClient()

	query := make(url.Values)
	query.Add("ownerId", owner.EncodeToString())

	request, err := http.NewRequest(http.MethodGet, testHost+"/v1/containers?"+query.Encode(), nil)
	require.NoError(t, err)
	request = request.WithContext(ctx)

	list := &apiserver.ContainerList{}
	doRequest(t, httpClient, request, http.StatusOK, list)

	require.Equal(t, len(ids), list.Size)

	require.Truef(t, containsContainer(list.Containers, cnrID.EncodeToString(), containerName), "list doesn't contain cnr '%s' with name '%s'", cnrID.EncodeToString(), containerName)
}

func containsContainer(containers []apiserver.ContainerInfo, cnrID, cnrName string) bool {
	for _, cnrInfo := range containers {
		if cnrInfo.ContainerId == cnrID {
			for _, attr := range cnrInfo.Attributes {
				if attr.Key == "Name" && attr.Value == cnrName {
					return true
				}
			}

			fmt.Println("container found but name doesn't match")
			return false
		}
	}

	return false
}

func bearerSigScheme() apiserver.SchemaType {
	if useWalletConnect {
		return apiserver.WALLETCONNECT
	}

	return apiserver.SHA512
}

func makeAuthTokenRequest(ctx context.Context, t *testing.T, records []apiserver.Record, httpClient *http.Client, forAllUsers bool) *handlers.BearerToken {
	key, err := keys.NewPrivateKeyFromHex(devenvPrivateKey)
	require.NoError(t, err)

	signer := user.NewAutoIDSignerRFC6979(key.PrivateKey)

	req := apiserver.FormBearerRequest{
		Issuer:  signer.UserID().String(),
		Records: records,
	}

	if !forAllUsers {
		owner := gateMetadataID(ctx, t).String()
		req.Owner = &owner
	}

	data, err := json.Marshal(req)
	require.NoError(t, err)

	request, err := http.NewRequest(http.MethodPost, testHost+"/v2/auth/bearer", bytes.NewReader(data))
	require.NoError(t, err)
	request = request.WithContext(ctx)
	request.Header.Add("Content-Type", "application/json")

	var stokenResp *apiserver.FormBearerResponse
	doRequest(t, httpClient, request, http.StatusOK, &stokenResp)

	binaryData, err := base64.StdEncoding.DecodeString(stokenResp.Token)
	require.NoError(t, err)

	if useWalletConnect {
		return signTokenWalletConnect(t, key, binaryData)
	}

	return signToken(t, key, binaryData)
}

func completeBearerToken(ctx context.Context, t *testing.T, httpClient *http.Client, bt *handlers.BearerToken) *apiserver.BinaryBearer {
	data, err := json.Marshal(apiserver.CompleteUnsignedBearerTokenRequest{
		Token:     bt.Token,
		Signature: bt.Signature,
		Key:       bt.Key,
		Scheme:    bearerSigScheme(),
	})
	require.NoError(t, err)

	request, err := http.NewRequest(http.MethodPost, testHost+"/v2/auth/bearer/complete", bytes.NewReader(data))
	require.NoError(t, err)
	request = request.WithContext(ctx)
	request.Header.Add("Content-Type", "application/json")

	resp := &apiserver.BinaryBearer{}
	doRequest(t, httpClient, request, http.StatusOK, resp)

	return resp
}

func makeV2AuthBearerRequest(ctx context.Context, t *testing.T, req apiserver.FormBearerRequest, httpClient *http.Client) *handlers.BearerToken {
	key, err := keys.NewPrivateKeyFromHex(devenvPrivateKey)
	require.NoError(t, err)

	signer := user.NewAutoIDSignerRFC6979(key.PrivateKey)
	req.Issuer = signer.UserID().String()

	data, err := json.Marshal(req)
	require.NoError(t, err)

	request, err := http.NewRequest(http.MethodPost, testHost+"/v2/auth/bearer", bytes.NewReader(data))
	require.NoError(t, err)
	request = request.WithContext(ctx)
	request.Header.Add("Content-Type", "application/json")

	var stokenResp *apiserver.FormBearerResponse
	doRequest(t, httpClient, request, http.StatusOK, &stokenResp)

	binaryData, err := base64.StdEncoding.DecodeString(stokenResp.Token)
	require.NoError(t, err)

	return signTokenV2(t, key, binaryData)
}

func signTokenV2(t *testing.T, key *keys.PrivateKey, data []byte) *handlers.BearerToken {
	signer := neofsecdsa.Signer(key.PrivateKey)
	sign, err := signer.Sign(data)
	require.NoError(t, err)

	return &handlers.BearerToken{
		Token:     base64.StdEncoding.EncodeToString(data),
		Signature: base64.StdEncoding.EncodeToString(sign),
		Key:       base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
	}
}

func signToken(t *testing.T, key *keys.PrivateKey, data []byte) *handlers.BearerToken {
	signer := neofsecdsa.Signer(key.PrivateKey)
	sign, err := signer.Sign(data)
	require.NoError(t, err)

	return &handlers.BearerToken{
		Token:     base64.StdEncoding.EncodeToString(data),
		Signature: hex.EncodeToString(sign),
		Key:       hex.EncodeToString(key.PublicKey().Bytes()),
	}
}

func signTokenWalletConnect(t *testing.T, key *keys.PrivateKey, data []byte) *handlers.BearerToken {
	signer := neofsecdsa.SignerWalletConnect(key.PrivateKey)
	signature, err := signer.Sign(data)
	require.NoError(t, err)

	return &handlers.BearerToken{
		Token:     base64.StdEncoding.EncodeToString(data),
		Signature: hex.EncodeToString(signature),
		Key:       hex.EncodeToString(key.PublicKey().Bytes()),
	}
}

func restContainerPostSessionTokenV2(ctx context.Context, t *testing.T, clientPool *pool.Pool, signer user.Signer) {
	var (
		ownerID    = signer.UserID()
		gateUserID = gateMetadataID(ctx, t)
	)

	tokenRequest := apiserver.SessionTokenV2Request{
		Contexts: []apiserver.TokenContext{{Verbs: []apiserver.TokenVerb{"CONTAINER_PUT"}}},
		Issuer:   ownerID.String(),
		Targets:  []string{gateUserID.String()},
	}

	httpClient := defaultHTTPClient()
	signedToken := getSignedSessionToken(ctx, t, tokenRequest, httpClient, signer)

	attrKey, attrValue := randomString(), randomString()
	userAttributes := map[string]string{
		attrKey: attrValue,
	}

	// try to create container without name but with name-scope-global
	body, err := json.Marshal(&apiserver.ContainerPostInfo{})
	require.NoError(t, err)

	reqURL, err := url.Parse(testHost + "/v1/containers")
	require.NoError(t, err)
	query := reqURL.Query()
	query.Add("name-scope-global", "true")
	reqURL.RawQuery = query.Encode()

	request, err := http.NewRequest(http.MethodPost, reqURL.String(), bytes.NewReader(body))
	require.NoError(t, err)
	prepareSessionV2Headers(request.Header, signedToken)

	doRequest(t, httpClient, request, http.StatusInternalServerError, nil)

	// create container with name in local scope
	containerPutInfo := &apiserver.ContainerPostInfo{
		Attributes: []apiserver.Attribute{{
			Key:   attrKey,
			Value: attrValue,
		}},
	}
	body, err = json.Marshal(containerPutInfo)
	require.NoError(t, err)

	reqURL, err = url.Parse(testHost + "/v1/containers")
	require.NoError(t, err)
	query = reqURL.Query()
	reqURL.RawQuery = query.Encode()

	request, err = http.NewRequest(http.MethodPost, reqURL.String(), bytes.NewReader(body))
	require.NoError(t, err)
	prepareSessionV2Headers(request.Header, signedToken)

	addr := &apiserver.PostContainerOK{}
	responseHeaders, _ := doRequest(t, httpClient, request, http.StatusCreated, addr)

	var CID cid.ID
	err = CID.DecodeString(addr.ContainerId)
	require.NoError(t, err)
	t.Logf("created container: %s", CID.String())
	require.Equal(t, handlers.LocationHeader(CID), responseHeaders.Get("Location"))

	cnr, err := clientPool.ContainerGet(ctx, CID, client.PrmContainerGet{})
	require.NoError(t, err)

	cnrAttr := maps.Collect(cnr.Attributes())

	for key, val := range userAttributes {
		require.Equal(t, val, cnrAttr[key])
	}
}

func doPostContainerRequestSessionV2(ctx context.Context, t *testing.T, httpClient *http.Client, signedToken string, body []byte, status int, model any) (http.Header, errorResponse) {
	request, err := http.NewRequest(http.MethodPost, testHost+"/v1/containers", bytes.NewReader(body))
	require.NoError(t, err)
	request = request.WithContext(ctx)
	prepareSessionV2Headers(request.Header, signedToken)

	header, payload := doRequest(t, httpClient, request, status, model)

	var er errorResponse
	require.NoError(t, json.Unmarshal(payload, &er))

	return header, er
}

func postContainerWithEACL(ctx context.Context, t *testing.T, httpClient *http.Client, signedToken string, req apiserver.ContainerPostInfo, status int, model any) (http.Header, errorResponse) {
	body, err := json.Marshal(&req)
	require.NoError(t, err)

	return doPostContainerRequestSessionV2(ctx, t, httpClient, signedToken, body, status, model)
}

func restContainerPostEACLSessionTokenV2(ctx context.Context, t *testing.T, clientPool *pool.Pool, signer user.Signer) {
	var (
		ownerID    = signer.UserID()
		gateUserID = gateMetadataID(ctx, t)
		httpClient = defaultHTTPClient()
		records    = []apiserver.Record{formRestrictRecord(apiserver.DELETE)}
	)

	// The SDK asserts CONTAINER_SET_EACL against a zero container ID, so the context
	// must not be bound to any particular container.
	signedToken := getSignedSessionToken(ctx, t, apiserver.SessionTokenV2Request{
		Contexts: []apiserver.TokenContext{{Verbs: []apiserver.TokenVerb{"CONTAINER_PUT", "CONTAINER_SET_EACL"}}},
		Issuer:   ownerID.String(),
		Targets:  []string{gateUserID.String()},
	}, httpClient, signer)

	putOnlyToken := getSignedSessionToken(ctx, t, apiserver.SessionTokenV2Request{
		Contexts: []apiserver.TokenContext{{Verbs: []apiserver.TokenVerb{"CONTAINER_PUT"}}},
		Issuer:   ownerID.String(),
		Targets:  []string{gateUserID.String()},
	}, httpClient, signer)

	var cnrID cid.ID

	t.Run("happy path", func(t *testing.T) {
		addr := &apiserver.PostContainerOK{}
		header, _ := postContainerWithEACL(ctx, t, httpClient, signedToken, apiserver.ContainerPostInfo{
			ContainerName: randomString(),
			BasicAcl:      acl.NamePublicRWExtended,
			Eacl:          records,
		}, http.StatusCreated, addr)

		require.NoError(t, cnrID.DecodeString(addr.ContainerId))
		require.Equal(t, handlers.LocationHeader(cnrID), header.Get("Location"))

		cnr, err := clientPool.ContainerGet(ctx, cnrID, client.PrmContainerGet{})
		require.NoError(t, err)
		require.True(t, cnr.BasicACL().Extendable())

		table, err := clientPool.ContainerEACL(ctx, cnrID, client.PrmContainerEACL{})
		require.NoError(t, err)

		expectedTable, err := util.ToNativeTable(records)
		require.NoError(t, err)
		expectedTable.SetCID(cnrID)

		require.Equal(t, expectedTable.Marshal(), table.Marshal())
	})

	t.Run("read back via REST", func(t *testing.T) {
		require.False(t, cnrID.IsZero(), "depends on the happy path")

		request, err := http.NewRequest(http.MethodGet, testHost+"/v1/containers/"+cnrID.EncodeToString()+"/eacl", nil)
		require.NoError(t, err)
		request = request.WithContext(ctx)

		responseTable := &apiserver.Eacl{}
		doRequest(t, httpClient, request, http.StatusOK, responseTable)

		require.Equal(t, cnrID.EncodeToString(), responseTable.ContainerId) //nolint:staticcheck // Returned until removed.

		actualTable, err := util.ToNativeTable(responseTable.Records)
		require.NoError(t, err)
		actualTable.SetCID(cnrID)

		expectedTable, err := util.ToNativeTable(records)
		require.NoError(t, err)
		expectedTable.SetCID(cnrID)

		require.Equal(t, expectedTable.Marshal(), actualTable.Marshal())
	})

	t.Run("non-extendable basic acl", func(t *testing.T) {
		for _, basicACL := range []string{"", acl.NamePublicRW} {
			_, er := postContainerWithEACL(ctx, t, httpClient, signedToken, apiserver.ContainerPostInfo{
				ContainerName: randomString(),
				BasicAcl:      basicACL,
				Eacl:          records,
			}, http.StatusBadRequest, nil)

			require.Contains(t, er.Message, "extended ACL is disabled")
		}
	})

	t.Run("token without CONTAINER_SET_EACL", func(t *testing.T) {
		_, er := postContainerWithEACL(ctx, t, httpClient, putOnlyToken, apiserver.ContainerPostInfo{
			ContainerName: randomString(),
			BasicAcl:      acl.NamePublicRWExtended,
			Eacl:          records,
		}, http.StatusBadRequest, nil)

		require.Contains(t, er.Message, "CONTAINER_SET_EACL")
	})

	t.Run("malformed record", func(t *testing.T) {
		oth := apiserver.OTHERS
		_, er := postContainerWithEACL(ctx, t, httpClient, signedToken, apiserver.ContainerPostInfo{
			ContainerName: randomString(),
			BasicAcl:      acl.NamePublicRWExtended,
			Eacl: []apiserver.Record{{
				Operation: apiserver.GET,
				Action:    apiserver.ALLOW,
				Filters: []apiserver.Filter{{
					HeaderType: apiserver.OBJECT,
					MatchType:  apiserver.NUMGT,
					Key:        "attr",
					Value:      "not-a-number",
				}},
				Targets: []apiserver.Target{{Role: &oth}},
			}},
		}, http.StatusBadRequest, nil)

		require.Contains(t, er.Message, "is not a valid numeric value")
	})

	t.Run("empty eacl", func(t *testing.T) {
		addr := &apiserver.PostContainerOK{}
		postContainerWithEACL(ctx, t, httpClient, signedToken, apiserver.ContainerPostInfo{
			ContainerName: randomString(),
			BasicAcl:      acl.NamePublicRWExtended,
			Eacl:          []apiserver.Record{},
		}, http.StatusCreated, addr)

		var emptyCnrID cid.ID
		require.NoError(t, emptyCnrID.DecodeString(addr.ContainerId))

		_, err := clientPool.ContainerEACL(ctx, emptyCnrID, client.PrmContainerEACL{})
		require.Error(t, err)
	})
}

func restContainerPostPlacementPolicies(ctx context.Context, t *testing.T, signer user.Signer) {
	var (
		httpClient  = defaultHTTPClient()
		signedToken = getSignedSessionToken(ctx, t, apiserver.SessionTokenV2Request{
			Contexts: []apiserver.TokenContext{{Verbs: []apiserver.TokenVerb{"CONTAINER_PUT"}}},
			Issuer:   signer.UserID().String(),
			Targets:  []string{gateMetadataID(ctx, t).String()},
		}, httpClient, signer)
	)

	// 4294967295 is the flexible CBF value: the number of selected nodes is not
	// limited by the selector count, and "SELECT *" is allowed.
	for _, tc := range []struct {
		name   string
		policy string
		// EC needs at least data+parity nodes to store an object, so
		// uploads are not checked on single-node test networks.
		upload bool
	}{
		{name: "REP select all", policy: "REP 1\nCBF 4294967295\nSELECT * FROM *", upload: true},
		{name: "EC select all", policy: "EC 1/1 IN X\nCBF 4294967295\nSELECT * FROM * AS X"},
		{name: "flexible CBF with numeric selector", policy: "REP 1\nCBF 4294967295\nSELECT 1 FROM *", upload: true},
		{name: "EC with MINPARTS", policy: "EC 1/1 MINPARTS 1 IN X\nCBF 4294967295\nSELECT * FROM * AS X"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := &apiserver.PostContainerOK{}
			postContainerWithEACL(ctx, t, httpClient, signedToken, apiserver.ContainerPostInfo{
				ContainerName:   randomString(),
				PlacementPolicy: tc.policy,
				BasicAcl:        acl.NamePublicRW,
			}, http.StatusCreated, addr)

			request, err := http.NewRequest(http.MethodGet, testHost+"/v1/containers/"+addr.ContainerId, nil)
			require.NoError(t, err)

			cnrInfo := &apiserver.ContainerInfo{}
			doRequest(t, httpClient, request.WithContext(ctx), http.StatusOK, cnrInfo)

			require.Equal(t, tc.policy, cnrInfo.PlacementPolicy)

			if !tc.upload {
				return
			}

			request, err = http.NewRequest(http.MethodPost, testHost+"/v1/objects/"+addr.ContainerId, bytes.NewBufferString("content of file"))
			require.NoError(t, err)
			request.Header.Set("Content-Type", "text/plain")

			doRequest(t, httpClient, request.WithContext(ctx), http.StatusOK, nil)
		})
	}

	for _, tc := range []struct {
		name   string
		policy string
		status int
		errMsg string
	}{
		{name: "REP 0", policy: "REP 0", status: http.StatusBadRequest, errMsg: "couldn't parse placement policy"},
		{name: "MINPARTS above data+parity", policy: "EC 1/1 MINPARTS 3", status: http.StatusBadRequest, errMsg: "couldn't parse placement policy"},
		// Rejected by the SDK client before the request is sent to NeoFS.
		{name: "select all without flexible CBF", policy: "REP 1\nSELECT * FROM *", status: http.StatusBadRequest,
			errMsg: "couldn't parse placement policy: invalid policy: invalid selector #0: zero count is allowed with flexible CBF only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, er := postContainerWithEACL(ctx, t, httpClient, signedToken, apiserver.ContainerPostInfo{
				ContainerName:   randomString(),
				PlacementPolicy: tc.policy,
			}, tc.status, nil)

			require.Contains(t, er.Message, tc.errMsg)
		})
	}
}

func prepareCommonHeaders(header http.Header, bearerToken *handlers.BearerToken) {
	header.Add("Content-Type", "application/json")
	header.Add(XBearerSignature, bearerToken.Signature)
	header.Add("Authorization", "Bearer "+bearerToken.Token)
	header.Add(XBearerSignatureKey, bearerToken.Key)
}

func prepareCommonHeadersSeparateBearerHeader(header http.Header, bearerToken *handlers.BearerToken) {
	header.Add("Content-Type", "application/json")
	header.Add(XBearerSignature, bearerToken.Signature)
	header.Add(neofsBearerToken, bearerToken.Token)
	header.Add(XBearerSignatureKey, bearerToken.Key)
}

func prepareSessionV2Headers(header http.Header, signedToken string) {
	header.Add("Content-Type", "application/json")
	header.Add("Authorization", "Bearer "+signedToken)
}

func createContainer(ctx context.Context, t *testing.T, clientPool *pool.Pool, owner user.ID, name string, signer user.Signer) cid.ID {
	var policy netmap.PlacementPolicy
	err := policy.DecodeString("REP 1")
	require.NoError(t, err)

	var cnr container.Container
	cnr.Init()
	cnr.SetOwner(owner)
	cnr.SetPlacementPolicy(policy)
	cnr.SetBasicACL(acl.PublicRWExtended)

	cnr.SetName(name)
	cnr.SetCreationTime(time.Now())

	networkInfo, err := clientPool.NetworkInfo(ctx, client.PrmNetworkInfo{})
	require.NoError(t, err)

	//nolint:staticcheck // removed after node 0.53.0
	if networkInfo.HomomorphicHashingDisabled() {
		//nolint:staticcheck // removed after node 0.53.0
		cnr.DisableHomomorphicHashing()
	}

	var prm client.PrmContainerPut

	CID, err := clientPool.ContainerPut(ctx, cnr, signer, prm)
	require.NoError(t, err)

	return CID
}

func createObject(ctx context.Context, t *testing.T, p *pool.Pool, ownerID *user.ID, cnrID cid.ID, headers map[string]string, payload []byte, signer user.Signer) oid.ID {
	attributes := make([]object.Attribute, 0, len(headers))

	for key, val := range headers {
		attr := object.NewAttribute(key, val)
		attributes = append(attributes, attr)
	}

	var obj object.Object
	obj.SetOwner(*ownerID)
	obj.SetContainerID(cnrID)
	obj.SetAttributes(attributes...)
	obj.SetPayload(payload)

	objID, err := slicer.Put(ctx, p, obj, signer, bytes.NewReader(payload), slicer.Options{})
	require.NoError(t, err)

	return objID
}

func restrictByEACL(ctx context.Context, t *testing.T, clientPool *pool.Pool, cnrID cid.ID, signer user.Signer) *eacl.Table {
	var records []eacl.Record
	for op := eacl.OperationGet; op <= eacl.OperationSearch; op++ {
		record := eacl.ConstructRecord(eacl.ActionDeny, op, []eacl.Target{eacl.NewTargetByRole(eacl.RoleOthers)})
		records = append(records, record)
	}

	cnr, err := clientPool.ContainerGet(ctx, cnrID, client.PrmContainerGet{})
	require.NoError(t, err)

	var prm client.PrmContainerSetEACL
	prm.AttachContainerRevision(cnr.Revision())

	table := eacl.NewTableForContainer(cnrID, records)
	err = clientPool.ContainerSetEACL(ctx, table, signer, prm)
	require.NoError(t, err)

	return &table
}

func restBalance(_ context.Context, t *testing.T) {
	httpClient := &http.Client{Timeout: 30 * time.Second}
	reqURL, err := url.Parse(testHost + "/v1/accounting/balance/NPFCqWHfi9ixCJRu7DABRbVfXRbkSEr9Vo")
	require.NoError(t, err)

	request, err := http.NewRequest(http.MethodGet, reqURL.String(), nil)
	require.NoError(t, err)

	resp := &apiserver.Balance{}
	doRequest(t, httpClient, request, http.StatusOK, resp)
	require.Equal(t, "0", resp.Value)
	require.Equal(t, uint32(12), resp.Precision)
}

func restNewObjectUpload(ctx context.Context, t *testing.T, clientPool *pool.Pool, cnrID cid.ID, signer user.Signer) {
	restNewObjectUploadInt(ctx, t, clientPool, cnrID, signer, false, false)
}
func restNewObjectUploadCookie(ctx context.Context, t *testing.T, clientPool *pool.Pool, cnrID cid.ID, signer user.Signer) {
	restNewObjectUploadInt(ctx, t, clientPool, cnrID, signer, true, false)
}
func restNewObjectUploadWC(ctx context.Context, t *testing.T, clientPool *pool.Pool, cnrID cid.ID, signer user.Signer) {
	restNewObjectUploadInt(ctx, t, clientPool, cnrID, signer, false, true)
}
func restNewObjectUploadInt(ctx context.Context, t *testing.T, clientPool *pool.Pool, cnrID cid.ID, signer user.Signer, cookie bool, walletConnect bool) {
	records := []apiserver.Record{
		formAllowRecord(apiserver.PUT),
	}
	records = append(records, getRestrictBearerRecords()...)

	httpClient := defaultHTTPClient()
	bearerToken := makeAuthTokenRequest(ctx, t, records, httpClient, false)

	query := make(url.Values)
	query.Add(walletConnectQuery, strconv.FormatBool(useWalletConnect))

	resp := &apiserver.BinaryBearer{}
	if !walletConnect {
		resp = completeBearerToken(ctx, t, httpClient, bearerToken)
		_, err := base64.StdEncoding.DecodeString(resp.Token)
		require.NoError(t, err)
	}

	content := "content of file"
	attributes := map[string]string{
		object.AttributeFileName:    "newFile.txt",
		object.AttributeContentType: "application/octet-stream",
		"User-Attribute":            "user value",
		"FREE-case-kEy":             "other value",
		"Cyrillic-Attribute":        "Значение атрибута",
		"Symbols-Attribute":         "!#$%&*()_+-=[]{}|;:,.<>?/",
	}
	attributesJSON, err := json.Marshal(attributes)
	require.NoError(t, err)
	attributesBase64 := base64.StdEncoding.EncodeToString(attributesJSON)

	if !walletConnect {
		// Change the query, we only need the `fullBearer` parameter here.
		query = make(url.Values)
		query.Add(fullBearerQuery, "true")
	}
	body := bytes.NewBufferString(content)
	request, err := http.NewRequest(http.MethodPost, testHost+"/v1/objects/"+cnrID.String()+"?"+query.Encode(), body)
	require.NoError(t, err)

	if !walletConnect {
		request.Header.Set("Content-Type", "text/plain")
		if cookie {
			request.Header.Add("Cookie", "Bearer="+resp.Token+";")
		} else {
			request.Header.Add("Authorization", "Bearer "+resp.Token)
		}
	} else {
		prepareCommonHeaders(request.Header, bearerToken)
	}

	request.Header.Set("X-Attributes-Base64", attributesBase64)
	addr := &apiserver.AddressForUpload{}
	doRequest(t, httpClient, request, http.StatusOK, addr)

	var CID cid.ID
	err = CID.DecodeString(addr.ContainerId)
	require.NoError(t, err)

	var id oid.ID
	err = id.DecodeString(addr.ObjectId)
	require.NoError(t, err)

	var prm client.PrmObjectGet
	res, payloadReader, err := clientPool.ObjectGetInit(ctx, CID, id, signer, prm)
	require.NoError(t, err)

	payload := bytes.NewBuffer(nil)
	_, err = io.Copy(payload, payloadReader)
	require.NoError(t, err)
	require.Equal(t, content, payload.String())

	for _, attribute := range res.Attributes() {
		require.Equal(t, attributes[attribute.Key()], attribute.Value(), attribute.Key())
	}
}

func restNewObjectUploadExpirationEpoch(ctx context.Context, t *testing.T, cnrID cid.ID) {
	httpClient := defaultHTTPClient()
	bearerToken := makeAuthTokenRequest(ctx, t, append([]apiserver.Record{formAllowRecord(apiserver.PUT)}, getRestrictBearerRecords()...), httpClient, false)
	resp := completeBearerToken(ctx, t, httpClient, bearerToken)

	query := make(url.Values)
	query.Add(fullBearerQuery, "true")

	attributesJSON, err := json.Marshal(map[string]string{"__NEOFS__EXPIRATION_EPOCH": "100"})
	require.NoError(t, err)

	request, err := http.NewRequest(http.MethodPost, testHost+"/v1/objects/"+cnrID.String()+"?"+query.Encode(), bytes.NewBufferString("content of file"))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "text/plain")
	request.Header.Add("Authorization", "Bearer "+resp.Token)
	request.Header.Set("X-Attributes-Base64", base64.StdEncoding.EncodeToString(attributesJSON))

	doRequest(t, httpClient, request.WithContext(ctx), http.StatusBadRequest, nil)
}

func restNewObjectUploadExpirationTime(ctx context.Context, t *testing.T, clientPool *pool.Pool, cnrID cid.ID, signer user.Signer) {
	httpClient := defaultHTTPClient()
	bearerToken := makeAuthTokenRequest(ctx, t, append([]apiserver.Record{formAllowRecord(apiserver.PUT), formAllowRecord(apiserver.HEAD)}, getRestrictBearerRecords()...), httpClient, false)
	resp := completeBearerToken(ctx, t, httpClient, bearerToken)

	query := make(url.Values)
	query.Add(fullBearerQuery, "true")

	newRequest := func(t *testing.T, attributes map[string]string, headers map[string]string) *http.Request {
		request, err := http.NewRequest(http.MethodPost, testHost+"/v1/objects/"+cnrID.String()+"?"+query.Encode(), bytes.NewBufferString("content of file"))
		require.NoError(t, err)
		request.Header.Set("Content-Type", "text/plain")
		request.Header.Add("Authorization", "Bearer "+resp.Token)
		if attributes != nil {
			attributesJSON, err := json.Marshal(attributes)
			require.NoError(t, err)
			request.Header.Set("X-Attributes", string(attributesJSON))
		}
		for k, v := range headers {
			request.Header.Set(k, v)
		}

		return request.WithContext(ctx)
	}

	head := func(t *testing.T, addr *apiserver.AddressForUpload) object.Object {
		var id oid.ID
		require.NoError(t, id.DecodeString(addr.ObjectId))

		hdr, err := clientPool.ObjectHead(ctx, cnrID, id, signer, client.PrmObjectHead{})
		require.NoError(t, err)
		return *hdr
	}

	t.Run("timestamp", func(t *testing.T) {
		expTime := time.Now().Add(time.Hour).Truncate(time.Second)

		addr := &apiserver.AddressForUpload{}
		doRequest(t, httpClient, newRequest(t, nil, map[string]string{
			"X-Neofs-Expiration-Timestamp": strconv.FormatInt(expTime.Unix(), 10),
		}), http.StatusOK, addr)

		hdr := head(t, addr)
		require.True(t, expTime.Equal(hdr.ExpirationTime()), "expected %s, got %s", expTime, hdr.ExpirationTime())

		request, err := http.NewRequest(http.MethodHead, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_id/"+addr.ObjectId+"?"+query.Encode(), nil)
		require.NoError(t, err)
		request.Header.Set("Authorization", "Bearer "+resp.Token)

		headers, _ := doRequest(t, httpClient, request.WithContext(ctx), http.StatusOK, nil)
		require.Equal(t, strconv.FormatInt(expTime.Unix(), 10), headers.Get("X-Expiration-Timestamp"))
	})

	t.Run("duration", func(t *testing.T) {
		before := time.Now().Add(time.Hour).Truncate(time.Second)

		addr := &apiserver.AddressForUpload{}
		doRequest(t, httpClient, newRequest(t, nil, map[string]string{
			"X-Neofs-Expiration-Duration": "1h",
		}), http.StatusOK, addr)

		after := time.Now().Add(time.Hour)

		hdr := head(t, addr)
		actual := hdr.ExpirationTime()
		require.False(t, actual.Before(before), "expected not before %s, got %s", before, actual)
		require.False(t, actual.After(after), "expected not after %s, got %s", after, actual)
	})

	t.Run("in the past", func(t *testing.T) {
		doRequest(t, httpClient, newRequest(t, nil, map[string]string{
			"X-Neofs-Expiration-Timestamp": strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10),
		}), http.StatusBadRequest, nil)
	})
}

func restNewObjectUploadPayloadShapes(ctx context.Context, t *testing.T, clientPool *pool.Pool, cnrID cid.ID, signer user.Signer) {
	// Bigger than the SDK's internal payload chunk so that ReadFrom performs several sends.
	var large = make([]byte, 7<<20)
	_, err := rand.Read(large)
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		content []byte
		chunked bool
	}{
		{name: "empty", content: []byte{}},
		{name: "content", content: large},
		{name: "chunked multi-chunk", content: large, chunked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpClient := defaultHTTPClient()
			bearerToken := makeAuthTokenRequest(ctx, t, append([]apiserver.Record{formAllowRecord(apiserver.PUT)}, getRestrictBearerRecords()...), httpClient, false)
			resp := completeBearerToken(ctx, t, httpClient, bearerToken)

			query := make(url.Values)
			query.Add(fullBearerQuery, "true")

			request, err := http.NewRequest(http.MethodPost, testHost+"/v1/objects/"+cnrID.String()+"?"+query.Encode(), bytes.NewReader(tc.content))
			require.NoError(t, err)
			if tc.chunked {
				// Unknown length: makes net/http use chunked transfer encoding, so the
				// handler sees a negative ContentLength.
				request.ContentLength = -1
			} else {
				require.EqualValues(t, len(tc.content), request.ContentLength)
			}
			request.Header.Set("Content-Type", "application/octet-stream")
			request.Header.Add("Authorization", "Bearer "+resp.Token)

			addr := &apiserver.AddressForUpload{}
			doRequest(t, httpClient, request, http.StatusOK, addr)

			var id oid.ID
			require.NoError(t, id.DecodeString(addr.ObjectId))

			var prm client.PrmObjectGet
			hdr, payloadReader, err := clientPool.ObjectGetInit(ctx, cnrID, id, signer, prm)
			require.NoError(t, err)

			payload, err := io.ReadAll(payloadReader)
			require.NoError(t, err)
			require.EqualValues(t, len(tc.content), hdr.PayloadSize())
			require.Equal(t, tc.content, payload)
		})
	}

	t.Run("shortened", func(t *testing.T) {
		httpClient := defaultHTTPClient()
		bearerToken := makeAuthTokenRequest(ctx, t, append([]apiserver.Record{formAllowRecord(apiserver.PUT)}, getRestrictBearerRecords()...), httpClient, false)
		resp := completeBearerToken(ctx, t, httpClient, bearerToken)

		query := make(url.Values)
		query.Add(fullBearerQuery, "true")

		// net/http client refuses to send a body shorter than Content-Length, so
		// the request is written to the connection directly.
		const declaredLen = 64
		content := large[:declaredLen/2]

		conn, err := net.Dial("tcp", testListenAddress)
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()
		require.NoError(t, conn.SetDeadline(time.Now().Add(time.Minute)))

		_, err = fmt.Fprintf(conn, "POST /v1/objects/%s?%s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/octet-stream\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n%s",
			cnrID, query.Encode(), testListenAddress, resp.Token, declaredLen, content)
		require.NoError(t, err)
		// Signal the end of the body, but stay able to read the response.
		require.NoError(t, conn.(*net.TCPConn).CloseWrite())

		httpResp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		defer func() { _ = httpResp.Body.Close() }()
		respBody, err := io.ReadAll(httpResp.Body)
		require.NoError(t, err)

		require.Equal(t, http.StatusBadRequest, httpResp.StatusCode, "resp: %s", respBody)
		require.Contains(t, string(respBody), io.ErrUnexpectedEOF.Error())
	})
}

func restNewObjectUploadSessionTokenV2(ctx context.Context, t *testing.T, clientPool *pool.Pool, cnrID cid.ID, signer user.Signer, useBearer bool) {
	var (
		ownerID    = signer.UserID()
		gateUserID = gateMetadataID(ctx, t)
	)

	tokenRequest := apiserver.SessionTokenV2Request{
		Contexts: []apiserver.TokenContext{{ContainerID: cnrID.EncodeToString(), Verbs: []apiserver.TokenVerb{"OBJECT_PUT"}}},
		Issuer:   ownerID.String(),
		Targets:  []string{gateUserID.String()},
	}

	httpClient := defaultHTTPClient()
	signedToken := getSignedSessionToken(ctx, t, tokenRequest, httpClient, signer)

	content := randomString()
	attributes := map[string]string{
		object.AttributeFileName:    randomString(),
		object.AttributeContentType: "application/octet-stream",
		"User-Attribute":            randomString(),
		"FREE-case-kEy":             randomString(),
		"Cyrillic-Attribute":        "Значение атрибута",
		"Symbols-Attribute":         "!#$%&*()_+-=[]{}|;:,.<>?/",
	}
	attributesJSON, err := json.Marshal(attributes)
	require.NoError(t, err)

	attributesBase64 := base64.StdEncoding.EncodeToString(attributesJSON)
	query := make(url.Values)
	query.Add(walletConnectQuery, strconv.FormatBool(useWalletConnect))

	body := bytes.NewBufferString(content)
	request, err := http.NewRequest(http.MethodPost, testHost+"/v1/objects/"+cnrID.String()+"?"+query.Encode(), body)
	require.NoError(t, err)

	if useBearer {
		records := []apiserver.Record{
			formAllowRecord(apiserver.PUT),
		}
		records = append(records, getRestrictBearerRecords()...)

		bearerToken := makeAuthTokenRequest(ctx, t, records, httpClient, true)

		prepareCommonHeadersSeparateBearerHeader(request.Header, bearerToken)
	}

	request.Header.Add("Authorization", "Bearer "+signedToken)
	request.Header.Set("Content-Type", "text/plain")
	request.Header.Set("X-Attributes-Base64", attributesBase64)

	addr := &apiserver.AddressForUpload{}
	doRequest(t, httpClient, request, http.StatusOK, addr)

	var CID cid.ID
	err = CID.DecodeString(addr.ContainerId)
	require.NoError(t, err)

	var id oid.ID
	err = id.DecodeString(addr.ObjectId)
	require.NoError(t, err)

	var prm client.PrmObjectGet
	res, payloadReader, err := clientPool.ObjectGetInit(ctx, CID, id, signer, prm)
	require.NoError(t, err)

	payload := bytes.NewBuffer(nil)
	_, err = io.Copy(payload, payloadReader)
	require.NoError(t, err)
	require.Equal(t, content, payload.String())

	for _, attribute := range res.Attributes() {
		require.Equal(t, attributes[attribute.Key()], attribute.Value(), attribute.Key())
	}
}

func restNewObjectHead(ctx context.Context, t *testing.T, p *pool.Pool, ownerID *user.ID, cnrID cid.ID, signer user.Signer, walletConnect bool) {
	records := []apiserver.Record{
		formAllowRecord(apiserver.HEAD),
		formAllowRecord(apiserver.GET),
	}
	records = append(records, getRestrictBearerRecords()...)

	httpClient := defaultHTTPClient()
	bearerToken := makeAuthTokenRequest(ctx, t, records, httpClient, false)

	query := make(url.Values)
	query.Add(walletConnectQuery, strconv.FormatBool(useWalletConnect))

	resp := &apiserver.BinaryBearer{}
	if !walletConnect {
		resp = completeBearerToken(ctx, t, httpClient, bearerToken)
	}

	var (
		content      = []byte("some content")
		fileNameAttr = "head-obj-name-echo"
		attrKey      = "user-attribute"
		attrValue    = "user value"

		attributes = map[string]string{
			object.AttributeFileName:  fileNameAttr,
			object.AttributeTimestamp: strconv.FormatInt(time.Now().Unix(), 10),
			attrKey:                   attrValue,
		}
	)

	if !walletConnect {
		// Change the query, we only need the `fullBearer` parameter here.
		query = make(url.Values)
		query.Add(fullBearerQuery, "true")
	}

	t.Run("head", func(t *testing.T) {
		objID := createObject(ctx, t, p, ownerID, cnrID, attributes, content, signer)

		attrTS := getObjectCreateTimestamp(ctx, t, p, cnrID, objID, signer)
		createTS, err := strconv.ParseInt(attrTS, 10, 64)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodHead, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_id/"+objID.EncodeToString()+"?"+query.Encode(), nil)
		require.NoError(t, err)

		if !walletConnect {
			request.Header.Set("Authorization", "Bearer "+resp.Token)
		} else {
			prepareCommonHeaders(request.Header, bearerToken)
		}

		headers, _ := doRequest(t, httpClient, request, http.StatusOK, nil)
		require.NotEmpty(t, headers)

		// All attributes here are ASCII, so both the base64 and the plain-JSON
		// compatibility headers must be present.
		require.Contains(t, headers, "X-Attributes-Base64")
		require.Contains(t, headers, "X-Attributes")

		for key, vals := range headers {
			require.Len(t, vals, 1)

			switch key {
			case "X-Attributes-Base64":
				customAttr := decodeXAttributes(t, vals[0])
				require.Equal(t, fileNameAttr, customAttr[object.AttributeFileName])
				require.Equal(t, attrValue, customAttr[attrKey])
				require.Equal(t, strconv.FormatInt(createTS, 10), customAttr[object.AttributeTimestamp])
			case "X-Attributes":
				// Plain-JSON header kept for backward compatibility.
				var plainAttr map[string]string
				require.NoError(t, json.Unmarshal([]byte(vals[0]), &plainAttr))
				require.Equal(t, fileNameAttr, plainAttr[object.AttributeFileName])
				require.Equal(t, attrValue, plainAttr[attrKey])
				require.Equal(t, strconv.FormatInt(createTS, 10), plainAttr[object.AttributeTimestamp])
			case "Content-Disposition":
				require.Equal(t, "inline; filename="+fileNameAttr, vals[0])
			case "X-Object-Id":
				require.Equal(t, objID.String(), vals[0])
			case "Last-Modified":
				require.Equal(t, time.Unix(createTS, 0).UTC().Format(http.TimeFormat), vals[0])
			case "X-Owner-Id":
				require.Equal(t, signer.UserID().String(), vals[0])
			case "X-Container-Id":
				require.Equal(t, cnrID.String(), vals[0])
			case "Content-Length":
				require.Equal(t, strconv.FormatInt(int64(len(content)), 10), vals[0])
			case "Content-Type":
				require.Equal(t, "text/plain; charset=utf-8", vals[0])
			case "Date":
				tm, err := time.ParseInLocation(http.TimeFormat, vals[0], time.UTC)
				require.NoError(t, err)
				require.GreaterOrEqual(t, tm.Unix(), createTS)
			case "Access-Control-Allow-Origin":
				require.Equal(t, "*", vals[0])
			}
		}
	})

	t.Run("custom content-type", func(t *testing.T) {
		customContentType := "some/type"
		attributes[object.AttributeContentType] = customContentType

		objID := createObject(ctx, t, p, ownerID, cnrID, attributes, content, signer)

		attrTS := getObjectCreateTimestamp(ctx, t, p, cnrID, objID, signer)
		createTS, err := strconv.ParseInt(attrTS, 10, 64)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodHead, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_id/"+objID.EncodeToString()+"?"+query.Encode(), nil)
		require.NoError(t, err)

		if !walletConnect {
			request.Header.Set("Authorization", "Bearer "+resp.Token)
		} else {
			prepareCommonHeaders(request.Header, bearerToken)
		}

		headers, _ := doRequest(t, httpClient, request, http.StatusOK, nil)
		require.NotEmpty(t, headers)

		for key, vals := range headers {
			require.Len(t, vals, 1)

			switch key {
			case "X-Attributes-Base64":
				customAttr := decodeXAttributes(t, vals[0])
				require.Equal(t, fileNameAttr, customAttr[object.AttributeFileName])
				require.Equal(t, attrValue, customAttr[attrKey])
				require.Equal(t, strconv.FormatInt(createTS, 10), customAttr[object.AttributeTimestamp])
			case "Content-Disposition":
				require.Equal(t, "inline; filename="+fileNameAttr, vals[0])
			case "X-Object-Id":
				require.Equal(t, objID.String(), vals[0])
			case "Last-Modified":
				require.Equal(t, time.Unix(createTS, 0).UTC().Format(http.TimeFormat), vals[0])
			case "X-Owner-Id":
				require.Equal(t, signer.UserID().String(), vals[0])
			case "X-Container-Id":
				require.Equal(t, cnrID.String(), vals[0])
			case "Content-Length":
				require.Equal(t, strconv.FormatInt(int64(len(content)), 10), vals[0])
			case "Content-Type":
				require.Equal(t, customContentType, vals[0])
			case "Date":
				tm, err := time.ParseInLocation(http.TimeFormat, vals[0], time.UTC)
				require.NoError(t, err)
				require.GreaterOrEqual(t, tm.Unix(), createTS)
			case "Access-Control-Allow-Origin":
				require.Equal(t, "*", vals[0])
			}
		}
	})

	t.Run("non-ascii file name", func(t *testing.T) {
		const nonASCIIName = "Лев.txt"

		nonASCIIAttributes := map[string]string{
			object.AttributeFileName:  nonASCIIName,
			object.AttributeTimestamp: strconv.FormatInt(time.Now().Unix(), 10),
		}

		objID := createObject(ctx, t, p, ownerID, cnrID, nonASCIIAttributes, content, signer)

		request, err := http.NewRequest(http.MethodHead, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_id/"+objID.EncodeToString()+"?"+query.Encode(), nil)
		require.NoError(t, err)

		if !walletConnect {
			request.Header.Set("Authorization", "Bearer "+resp.Token)
		} else {
			prepareCommonHeaders(request.Header, bearerToken)
		}

		headers, _ := doRequest(t, httpClient, request, http.StatusOK, nil)
		require.NotEmpty(t, headers)

		// The name can't be carried by the plain filename parameter, so the
		// extended one is used instead.
		require.Equal(t, []string{"inline; filename*=utf-8''%D0%9B%D0%B5%D0%B2.txt"}, headers["Content-Disposition"])

		// Non-ASCII values are still omitted from the raw and plain-JSON headers.
		require.Empty(t, headers.Get("X-Attribute-FileName"))
		require.NotContains(t, headers, "X-Attributes")

		customAttr := decodeXAttributes(t, headers.Get("X-Attributes-Base64"))
		require.Equal(t, nonASCIIName, customAttr[object.AttributeFileName])
	})
}

func restNewObjectHeadSessionV2(ctx context.Context, t *testing.T, p *pool.Pool, cnrID cid.ID, signer, signerForToken user.Signer) {
	var (
		ownerID    = signer.UserID()
		gateUserID = gateMetadataID(ctx, t)
	)

	tokenRequest := apiserver.SessionTokenV2Request{
		Contexts: []apiserver.TokenContext{{ContainerID: cnrID.String(), Verbs: []apiserver.TokenVerb{"OBJECT_HEAD", "OBJECT_SEARCH", "OBJECT_GET"}}},
		Issuer:   ownerID.String(),
		Targets:  []string{gateUserID.String()},
	}

	httpClient := defaultHTTPClient()
	signedToken := getSignedSessionToken(ctx, t, tokenRequest, httpClient, signerForToken)

	var (
		content      = []byte(randomString())
		fileNameAttr = randomString()
		attrKey      = randomString()
		attrValue    = randomString()

		attributes = map[string]string{
			object.AttributeFileName:  fileNameAttr,
			object.AttributeTimestamp: strconv.FormatInt(time.Now().Unix(), 10),
			attrKey:                   attrValue,
		}
	)

	t.Run("head", func(t *testing.T) {
		objID := createObject(ctx, t, p, &ownerID, cnrID, attributes, content, signer)

		attrTS := getObjectCreateTimestamp(ctx, t, p, cnrID, objID, signer)
		createTS, err := strconv.ParseInt(attrTS, 10, 64)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodHead, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_id/"+objID.EncodeToString(), nil)
		require.NoError(t, err)

		prepareSessionV2Headers(request.Header, signedToken)

		headers, _ := doRequest(t, httpClient, request, http.StatusOK, nil)
		require.NotEmpty(t, headers)

		for key, vals := range headers {
			require.Len(t, vals, 1)

			switch key {
			case "X-Attributes-Base64":
				customAttr := decodeXAttributes(t, vals[0])
				require.Equal(t, fileNameAttr, customAttr[object.AttributeFileName])
				require.Equal(t, attrValue, customAttr[attrKey])
				require.Equal(t, strconv.FormatInt(createTS, 10), customAttr[object.AttributeTimestamp])
			case "Content-Disposition":
				require.Equal(t, "inline; filename="+fileNameAttr, vals[0])
			case "X-Object-Id":
				require.Equal(t, objID.String(), vals[0])
			case "Last-Modified":
				require.Equal(t, time.Unix(createTS, 0).UTC().Format(http.TimeFormat), vals[0])
			case "X-Owner-Id":
				require.Equal(t, signer.UserID().String(), vals[0])
			case "X-Container-Id":
				require.Equal(t, cnrID.String(), vals[0])
			case "Content-Length":
				require.Equal(t, strconv.FormatInt(int64(len(content)), 10), vals[0])
			case "Content-Type":
				require.Equal(t, "text/plain; charset=utf-8", vals[0])
			case "Date":
				tm, err := time.ParseInLocation(http.TimeFormat, vals[0], time.UTC)
				require.NoError(t, err)
				require.GreaterOrEqual(t, tm.Unix(), createTS)
			case "Access-Control-Allow-Origin":
				require.Equal(t, "*", vals[0])
			}
		}
	})

	t.Run("custom content-type", func(t *testing.T) {
		customContentType := "some/type"
		attributes[object.AttributeContentType] = customContentType

		objID := createObject(ctx, t, p, &ownerID, cnrID, attributes, content, signer)

		attrTS := getObjectCreateTimestamp(ctx, t, p, cnrID, objID, signer)
		createTS, err := strconv.ParseInt(attrTS, 10, 64)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodHead, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_id/"+objID.EncodeToString(), nil)
		require.NoError(t, err)

		prepareSessionV2Headers(request.Header, signedToken)

		headers, _ := doRequest(t, httpClient, request, http.StatusOK, nil)
		require.NotEmpty(t, headers)

		for key, vals := range headers {
			require.Len(t, vals, 1)

			switch key {
			case "X-Attributes-Base64":
				customAttr := decodeXAttributes(t, vals[0])
				require.Equal(t, fileNameAttr, customAttr[object.AttributeFileName])
				require.Equal(t, attrValue, customAttr[attrKey])
				require.Equal(t, strconv.FormatInt(createTS, 10), customAttr[object.AttributeTimestamp])
			case "Content-Disposition":
				require.Equal(t, "inline; filename="+fileNameAttr, vals[0])
			case "X-Object-Id":
				require.Equal(t, objID.String(), vals[0])
			case "Last-Modified":
				require.Equal(t, time.Unix(createTS, 0).UTC().Format(http.TimeFormat), vals[0])
			case "X-Owner-Id":
				require.Equal(t, signer.UserID().String(), vals[0])
			case "X-Container-Id":
				require.Equal(t, cnrID.String(), vals[0])
			case "Content-Length":
				require.Equal(t, strconv.FormatInt(int64(len(content)), 10), vals[0])
			case "Content-Type":
				require.Equal(t, customContentType, vals[0])
			case "Date":
				tm, err := time.ParseInLocation(http.TimeFormat, vals[0], time.UTC)
				require.NoError(t, err)
				require.GreaterOrEqual(t, tm.Unix(), createTS)
			case "Access-Control-Allow-Origin":
				require.Equal(t, "*", vals[0])
			}
		}
	})
}

func restShareObjectToAccountWithBearerAndSessionV2(ctx context.Context, t *testing.T, p *pool.Pool, cnrID cid.ID, objOwnerSigner user.Signer) {
	key, err := keys.NewPrivateKey()
	require.NoError(t, err)

	var (
		signer2 = user.NewAutoIDSigner(key.PrivateKey)
		issuer2 = signer2.UserID()

		objOwnerIssuer = objOwnerSigner.UserID()
		gateUserID     = gateMetadataID(ctx, t)

		tokenRequest = apiserver.SessionTokenV2Request{
			Contexts: []apiserver.TokenContext{{ContainerID: cnrID.String(), Verbs: []apiserver.TokenVerb{"OBJECT_GET"}}},
			Issuer:   issuer2.String(),
			Targets:  []string{gateUserID.String()},
		}

		httpClient  = defaultHTTPClient()
		signedToken = getSignedSessionToken(ctx, t, tokenRequest, httpClient, signer2)

		content      = []byte(randomString())
		fileNameAttr = randomString()
		attrKey      = randomString()
		attrValue    = randomString()

		attributes = map[string]string{
			object.AttributeFileName:  fileNameAttr,
			object.AttributeTimestamp: strconv.FormatInt(time.Now().Unix(), 10),
			attrKey:                   attrValue,
		}
	)

	t.Run("get", func(t *testing.T) {
		objID := createObject(ctx, t, p, &objOwnerIssuer, cnrID, attributes, content, objOwnerSigner)
		bt := v2AuthBearer2(ctx, t, objOwnerIssuer, objID, issuer2)

		attrTS := getObjectCreateTimestamp(ctx, t, p, cnrID, objID, objOwnerSigner)
		createTS, err := strconv.ParseInt(attrTS, 10, 64)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodGet, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_id/"+objID.EncodeToString(), nil)
		require.NoError(t, err)

		prepareSessionV2Headers(request.Header, signedToken)

		request.Header.Set("NeoFS-Bearer-Token", base64.StdEncoding.EncodeToString(bt.Marshal()))

		headers, _ := doRequest(t, httpClient, request, http.StatusOK, nil)
		require.NotEmpty(t, headers)

		for key, vals := range headers {
			require.Len(t, vals, 1)

			switch key {
			case "X-Attributes-Base64":
				customAttr := decodeXAttributes(t, vals[0])
				require.Equal(t, fileNameAttr, customAttr[object.AttributeFileName])
				require.Equal(t, attrValue, customAttr[attrKey])
				require.Equal(t, strconv.FormatInt(createTS, 10), customAttr[object.AttributeTimestamp])
			case "Content-Disposition":
				require.Equal(t, "inline; filename="+fileNameAttr, vals[0])
			case "X-Object-Id":
				require.Equal(t, objID.String(), vals[0])
			case "Last-Modified":
				require.Equal(t, time.Unix(createTS, 0).UTC().Format(http.TimeFormat), vals[0])
			case "X-Owner-Id":
				require.Equal(t, objOwnerSigner.UserID().String(), vals[0])
			case "X-Container-Id":
				require.Equal(t, cnrID.String(), vals[0])
			case "Content-Length":
				require.Equal(t, strconv.FormatInt(int64(len(content)), 10), vals[0])
			case "Content-Type":
				require.Equal(t, "text/plain; charset=utf-8", vals[0])
			case "Date":
				tm, err := time.ParseInLocation(http.TimeFormat, vals[0], time.UTC)
				require.NoError(t, err)
				require.GreaterOrEqual(t, tm.Unix(), createTS)
			case "Access-Control-Allow-Origin":
				require.Equal(t, "*", vals[0])
			}
		}
	})
}

func restNewObjectHeadByAttribute(ctx context.Context, t *testing.T, p *pool.Pool, ownerID *user.ID, cnrID cid.ID, signer user.Signer, walletConnect bool) {
	records := []apiserver.Record{
		formAllowRecord(apiserver.HEAD),
		formAllowRecord(apiserver.GET),
		formAllowRecord(apiserver.SEARCH),
	}
	records = append(records, getRestrictBearerRecords()...)

	httpClient := defaultHTTPClient()
	bearerToken := makeAuthTokenRequest(ctx, t, records, httpClient, false)

	query := make(url.Values)
	query.Add(walletConnectQuery, strconv.FormatBool(useWalletConnect))

	resp := &apiserver.BinaryBearer{}
	if !walletConnect {
		resp = completeBearerToken(ctx, t, httpClient, bearerToken)
	}

	var (
		content      = []byte("some content")
		fileNameAttr = "new-head-obj-by-attr-name-" + strconv.FormatBool(walletConnect)
		attrKey      = "soME-attribute"
		attrValue    = "user value"
		attributes   = map[string]string{
			object.AttributeFileName:  fileNameAttr,
			object.AttributeTimestamp: strconv.FormatInt(time.Now().Unix(), 10),
			attrKey:                   attrValue,
		}
	)

	if !walletConnect {
		query = make(url.Values)
		query.Add(fullBearerQuery, "true")
	}

	t.Run("head", func(t *testing.T) {
		objID := createObject(ctx, t, p, ownerID, cnrID, attributes, content, signer)

		attrTS := getObjectCreateTimestamp(ctx, t, p, cnrID, objID, signer)
		createTS, err := strconv.ParseInt(attrTS, 10, 64)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodHead, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_attribute/"+object.AttributeFileName+"/"+fileNameAttr+"?"+query.Encode(), nil)
		require.NoError(t, err)

		if !walletConnect {
			request.Header.Set("Authorization", "Bearer "+resp.Token)
		} else {
			prepareCommonHeaders(request.Header, bearerToken)
		}

		headers, _ := doRequest(t, httpClient, request, http.StatusOK, nil)
		require.NotEmpty(t, headers)

		for key, vals := range headers {
			require.Len(t, vals, 1)

			switch key {
			case "X-Attributes-Base64":
				customAttr := decodeXAttributes(t, vals[0])
				require.Equal(t, fileNameAttr, customAttr[object.AttributeFileName])
				require.Equal(t, attrValue, customAttr[attrKey])
				require.Equal(t, strconv.FormatInt(createTS, 10), customAttr[object.AttributeTimestamp])
			case "Content-Disposition":
				require.Equal(t, "inline; filename="+fileNameAttr, vals[0])
			case "X-Object-Id":
				require.Equal(t, objID.String(), vals[0])
			case "Last-Modified":
				require.Equal(t, time.Unix(createTS, 0).UTC().Format(http.TimeFormat), vals[0])
			case "X-Owner-Id":
				require.Equal(t, signer.UserID().String(), vals[0])
			case "X-Container-Id":
				require.Equal(t, cnrID.String(), vals[0])
			case "Content-Length":
				require.Equal(t, strconv.FormatInt(int64(len(content)), 10), vals[0])
			case "Content-Type":
				require.Equal(t, "text/plain; charset=utf-8", vals[0])
			case "Date":
				tm, err := time.ParseInLocation(http.TimeFormat, vals[0], time.UTC)
				require.NoError(t, err)
				require.GreaterOrEqual(t, tm.Unix(), createTS)
			case "Access-Control-Allow-Origin":
				require.Equal(t, "*", vals[0])
			}
		}
	})

	t.Run("head multi-segment path attribute", func(t *testing.T) {
		multiSegmentName := "path/" + fileNameAttr
		attributes[object.AttributeFileName] = multiSegmentName

		objID := createObject(ctx, t, p, ownerID, cnrID, attributes, content, signer)

		attrTS := getObjectCreateTimestamp(ctx, t, p, cnrID, objID, signer)
		createTS, err := strconv.ParseInt(attrTS, 10, 64)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodHead, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_attribute/"+object.AttributeFileName+"/"+multiSegmentName+"?"+query.Encode(), nil)
		require.NoError(t, err)

		if !walletConnect {
			request.Header.Set("Authorization", "Bearer "+resp.Token)
		} else {
			prepareCommonHeaders(request.Header, bearerToken)
		}

		headers, _ := doRequest(t, httpClient, request, http.StatusOK, nil)
		require.NotEmpty(t, headers)

		for key, vals := range headers {
			require.Len(t, vals, 1)

			switch key {
			case "X-Attributes-Base64":
				customAttr := decodeXAttributes(t, vals[0])
				require.Equal(t, multiSegmentName, customAttr[object.AttributeFileName])
				require.Equal(t, attrValue, customAttr[attrKey])
				require.Equal(t, strconv.FormatInt(createTS, 10), customAttr[object.AttributeTimestamp])
			case "Content-Disposition":
				require.Equal(t, "inline; filename="+fileNameAttr, vals[0])
			case "X-Object-Id":
				require.Equal(t, objID.String(), vals[0])
			case "Last-Modified":
				require.Equal(t, time.Unix(createTS, 0).UTC().Format(http.TimeFormat), vals[0])
			case "X-Owner-Id":
				require.Equal(t, signer.UserID().String(), vals[0])
			case "X-Container-Id":
				require.Equal(t, cnrID.String(), vals[0])
			case "Content-Length":
				require.Equal(t, strconv.FormatInt(int64(len(content)), 10), vals[0])
			case "Content-Type":
				require.Equal(t, "text/plain; charset=utf-8", vals[0])
			case "Date":
				tm, err := time.ParseInLocation(http.TimeFormat, vals[0], time.UTC)
				require.NoError(t, err)
				require.GreaterOrEqual(t, tm.Unix(), createTS)
			case "Access-Control-Allow-Origin":
				require.Equal(t, "*", vals[0])
			}
		}
	})
}

func restNewObjectHeadByAttributeSessionV2(ctx context.Context, t *testing.T, p *pool.Pool, cnrID cid.ID, signer, signerForToken user.Signer) {
	var (
		ownerID    = signer.UserID()
		gateUserID = gateMetadataID(ctx, t)
	)

	tokenRequest := apiserver.SessionTokenV2Request{
		Contexts: []apiserver.TokenContext{{ContainerID: cnrID.String(), Verbs: []apiserver.TokenVerb{"OBJECT_HEAD", "OBJECT_SEARCH", "OBJECT_GET"}}},
		Issuer:   ownerID.String(),
		Targets:  []string{gateUserID.String()},
	}

	httpClient := defaultHTTPClient()
	signedToken := getSignedSessionToken(ctx, t, tokenRequest, httpClient, signerForToken)

	var (
		content      = []byte(randomString())
		fileNameAttr = randomString()
		attrKey      = randomString()
		attrValue    = randomString()
		attributes   = map[string]string{
			object.AttributeFileName:  fileNameAttr,
			object.AttributeTimestamp: strconv.FormatInt(time.Now().Unix(), 10),
			attrKey:                   attrValue,
		}
	)

	t.Run("head", func(t *testing.T) {
		objID := createObject(ctx, t, p, &ownerID, cnrID, attributes, content, signer)

		attrTS := getObjectCreateTimestamp(ctx, t, p, cnrID, objID, signer)
		createTS, err := strconv.ParseInt(attrTS, 10, 64)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodHead, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_attribute/"+object.AttributeFileName+"/"+fileNameAttr, nil)
		require.NoError(t, err)

		prepareSessionV2Headers(request.Header, signedToken)

		headers, _ := doRequest(t, httpClient, request, http.StatusOK, nil)
		require.NotEmpty(t, headers)

		for key, vals := range headers {
			require.Len(t, vals, 1)

			switch key {
			case "X-Attributes-Base64":
				customAttr := decodeXAttributes(t, vals[0])
				require.Equal(t, fileNameAttr, customAttr[object.AttributeFileName])
				require.Equal(t, attrValue, customAttr[attrKey])
				require.Equal(t, strconv.FormatInt(createTS, 10), customAttr[object.AttributeTimestamp])
			case "Content-Disposition":
				require.Equal(t, "inline; filename="+fileNameAttr, vals[0])
			case "X-Object-Id":
				require.Equal(t, objID.String(), vals[0])
			case "Last-Modified":
				require.Equal(t, time.Unix(createTS, 0).UTC().Format(http.TimeFormat), vals[0])
			case "X-Owner-Id":
				require.Equal(t, signer.UserID().String(), vals[0])
			case "X-Container-Id":
				require.Equal(t, cnrID.String(), vals[0])
			case "Content-Length":
				require.Equal(t, strconv.FormatInt(int64(len(content)), 10), vals[0])
			case "Content-Type":
				require.Equal(t, "text/plain; charset=utf-8", vals[0])
			case "Date":
				tm, err := time.ParseInLocation(http.TimeFormat, vals[0], time.UTC)
				require.NoError(t, err)
				require.GreaterOrEqual(t, tm.Unix(), createTS)
			case "Access-Control-Allow-Origin":
				require.Equal(t, "*", vals[0])
			}
		}
	})

	t.Run("head multi-segment path attribute", func(t *testing.T) {
		multiSegmentName := "path/" + fileNameAttr
		attributes[object.AttributeFileName] = multiSegmentName

		objID := createObject(ctx, t, p, &ownerID, cnrID, attributes, content, signer)

		attrTS := getObjectCreateTimestamp(ctx, t, p, cnrID, objID, signer)
		createTS, err := strconv.ParseInt(attrTS, 10, 64)
		require.NoError(t, err)

		request, err := http.NewRequest(http.MethodHead, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_attribute/"+object.AttributeFileName+"/"+multiSegmentName, nil)
		require.NoError(t, err)

		prepareSessionV2Headers(request.Header, signedToken)

		headers, _ := doRequest(t, httpClient, request, http.StatusOK, nil)
		require.NotEmpty(t, headers)

		for key, vals := range headers {
			require.Len(t, vals, 1)

			switch key {
			case "X-Attributes-Base64":
				customAttr := decodeXAttributes(t, vals[0])
				require.Equal(t, multiSegmentName, customAttr[object.AttributeFileName])
				require.Equal(t, attrValue, customAttr[attrKey])
				require.Equal(t, strconv.FormatInt(createTS, 10), customAttr[object.AttributeTimestamp])
			case "Content-Disposition":
				require.Equal(t, "inline; filename="+fileNameAttr, vals[0])
			case "X-Object-Id":
				require.Equal(t, objID.String(), vals[0])
			case "Last-Modified":
				require.Equal(t, time.Unix(createTS, 0).UTC().Format(http.TimeFormat), vals[0])
			case "X-Owner-Id":
				require.Equal(t, signer.UserID().String(), vals[0])
			case "X-Container-Id":
				require.Equal(t, cnrID.String(), vals[0])
			case "Content-Length":
				require.Equal(t, strconv.FormatInt(int64(len(content)), 10), vals[0])
			case "Content-Type":
				require.Equal(t, "text/plain; charset=utf-8", vals[0])
			case "Date":
				tm, err := time.ParseInLocation(http.TimeFormat, vals[0], time.UTC)
				require.NoError(t, err)
				require.GreaterOrEqual(t, tm.Unix(), createTS)
			case "Access-Control-Allow-Origin":
				require.Equal(t, "*", vals[0])
			}
		}
	})
}

func restNewObjectGetByAttribute(ctx context.Context, t *testing.T, p *pool.Pool, ownerID *user.ID, cnrID cid.ID, signer user.Signer, walletConnect, addRange bool) {
	records := []apiserver.Record{
		formAllowRecord(apiserver.GET),
		formAllowRecord(apiserver.SEARCH),
		formAllowRecord(apiserver.HEAD),
	}
	records = append(records, getRestrictBearerRecords()...)

	httpClient := defaultHTTPClient()
	bearerToken := makeAuthTokenRequest(ctx, t, records, httpClient, false)

	query := make(url.Values)
	query.Add(walletConnectQuery, strconv.FormatBool(useWalletConnect))

	resp := &apiserver.BinaryBearer{}
	if !walletConnect {
		resp = completeBearerToken(ctx, t, httpClient, bearerToken)
	}

	var (
		content      = []byte("some content")
		fileNameAttr = "new-get-obj-by-attr-name-" + strconv.FormatBool(walletConnect) + strconv.FormatBool(addRange)
		createTS     = time.Now().Unix()
		attrKey      = "user-attribute"
		attrValue    = "user value"
		attributes   = map[string]string{
			object.AttributeFileName:  fileNameAttr,
			object.AttributeTimestamp: strconv.FormatInt(createTS, 10),
			attrKey:                   attrValue,
		}
	)

	t.Run("get", func(t *testing.T) {
		objID := createObject(ctx, t, p, ownerID, cnrID, attributes, content, signer)

		if !walletConnect {
			// Change the query, we only need the `fullBearer` parameter here.
			query = make(url.Values)
			query.Add(fullBearerQuery, "true")
		}

		request, err := http.NewRequest(http.MethodGet, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_attribute/"+object.AttributeFileName+"/"+fileNameAttr+"?"+query.Encode(), nil)
		require.NoError(t, err)

		if !walletConnect {
			request.Header.Set("Authorization", "Bearer "+resp.Token)
		} else {
			prepareCommonHeaders(request.Header, bearerToken)
		}

		start, end := 5, 10
		status := http.StatusOK
		if addRange {
			request.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
			status = http.StatusPartialContent
		}

		headers, rawPayload := doRequest(t, httpClient, request, status, nil)

		require.NotEmpty(t, headers)

		for key, vals := range headers {
			require.Len(t, vals, 1)

			switch key {
			case "X-Attributes-Base64":
				customAttr := decodeXAttributes(t, vals[0])
				require.Equal(t, fileNameAttr, customAttr[object.AttributeFileName])
				require.Equal(t, attrValue, customAttr[attrKey])
				require.Equal(t, strconv.FormatInt(createTS, 10), customAttr[object.AttributeTimestamp])
			case "Content-Disposition":
				require.Equal(t, "inline; filename="+fileNameAttr, vals[0])
			case "X-Object-Id":
				require.Equal(t, objID.String(), vals[0])
			case "Last-Modified":
				require.Equal(t, time.Unix(createTS, 0).UTC().Format(http.TimeFormat), vals[0])
			case "X-Owner-Id":
				require.Equal(t, signer.UserID().String(), vals[0])
			case "X-Container-Id":
				require.Equal(t, cnrID.String(), vals[0])
			case "Content-Length":
				if addRange {
					require.Equal(t, strconv.Itoa(end-start+1), vals[0])
				} else {
					require.Equal(t, strconv.Itoa(len(content)), vals[0])
				}
			case "Content-Type":
				require.Equal(t, "text/plain; charset=utf-8", vals[0])
			case "Date":
				tm, err := time.ParseInLocation(http.TimeFormat, vals[0], time.UTC)
				require.NoError(t, err)
				require.GreaterOrEqual(t, tm.Unix(), createTS)
			case "Access-Control-Allow-Origin":
				require.Equal(t, "*", vals[0])
			case "Content-Range":
				require.Equal(t, fmt.Sprintf("bytes %d-%d/%d", start, end, len(content)), vals[0])
			}
		}

		if addRange {
			require.Equal(t, content[start:end+1], rawPayload)
		} else {
			require.Equal(t, content, rawPayload)
		}
	})
}

func restNewObjectGetRanges(ctx context.Context, t *testing.T, p *pool.Pool, ownerID *user.ID, cnrID cid.ID, signer user.Signer) {
	records := []apiserver.Record{
		formAllowRecord(apiserver.GET),
		formAllowRecord(apiserver.SEARCH),
		formAllowRecord(apiserver.HEAD),
	}
	records = append(records, getRestrictBearerRecords()...)

	httpClient := defaultHTTPClient()
	bearerToken := makeAuthTokenRequest(ctx, t, records, httpClient, false)
	bearer := completeBearerToken(ctx, t, httpClient, bearerToken)

	query := make(url.Values)
	query.Add(fullBearerQuery, "true")

	content := []byte("some content") // 12 bytes.

	// The Content-Type attribute is deliberately omitted for one object.
	sniffedID := createObject(ctx, t, p, ownerID, cnrID, map[string]string{
		object.AttributeFileName: "new-get-obj-ranges-sniffed",
	}, content, signer)
	typedID := createObject(ctx, t, p, ownerID, cnrID, map[string]string{
		object.AttributeFileName:    "new-get-obj-ranges-typed",
		object.AttributeContentType: "application/octet-stream",
	}, content, signer)

	doRangeRequest := func(t *testing.T, objID oid.ID, rangeParam string, expectedCode int) (http.Header, []byte) {
		request, err := http.NewRequest(http.MethodGet, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_id/"+objID.EncodeToString()+"?"+query.Encode(), nil)
		require.NoError(t, err)
		request.Header.Set("Authorization", "Bearer "+bearer.Token)
		request.Header.Set("Range", rangeParam)

		return doRequest(t, httpClient, request, expectedCode, nil)
	}

	satisfiable := []struct {
		rangeParam string
		start      int
		end        int
	}{
		{rangeParam: "bytes=0-4", start: 0, end: 4},
		{rangeParam: "bytes=5-10", start: 5, end: 10},
		{rangeParam: "bytes=5-", start: 5, end: 11},
		{rangeParam: "bytes=-5", start: 7, end: 11},
		{rangeParam: "bytes=0-", start: 0, end: 11},
		// The last byte position beyond the payload is trimmed to the object end.
		{rangeParam: "bytes=5-100", start: 5, end: 11},
		// The suffix length beyond the payload means the whole object.
		{rangeParam: "bytes=-100", start: 0, end: 11},
		{rangeParam: "bytes=11-11", start: 11, end: 11},
	}

	for _, objID := range []oid.ID{sniffedID, typedID} {
		for _, tc := range satisfiable {
			t.Run(tc.rangeParam+"/"+objID.String(), func(t *testing.T) {
				headers, payload := doRangeRequest(t, objID, tc.rangeParam, http.StatusPartialContent)

				require.Equal(t, content[tc.start:tc.end+1], payload)
				require.Equal(t, fmt.Sprintf("bytes %d-%d/%d", tc.start, tc.end, len(content)), headers.Get("Content-Range"))
				require.Equal(t, strconv.Itoa(tc.end-tc.start+1), headers.Get("Content-Length"))
				require.Equal(t, "bytes", headers.Get("Accept-Ranges"))
			})
		}
	}

	t.Run("content type", func(t *testing.T) {
		// Detected from the payload, no matter where the range starts.
		ranges := []string{"bytes=0-4", "bytes=5-10", "bytes=-5"}
		for _, rangeParam := range ranges {
			headers, _ := doRangeRequest(t, sniffedID, rangeParam, http.StatusPartialContent)
			require.Equal(t, "text/plain; charset=utf-8", headers.Get("Content-Type"), rangeParam)
		}

		// Taken from the object attribute.
		headers, _ := doRangeRequest(t, typedID, "bytes=5-10", http.StatusPartialContent)
		require.Equal(t, "application/octet-stream", headers.Get("Content-Type"))
	})

	t.Run("not satisfiable", func(t *testing.T) {
		ranges := []string{
			"bytes=12-",     // The first byte position is the payload size.
			"bytes=12-20",   // The whole range is beyond the payload.
			"bytes=100-200", // Far beyond the payload.
			"bytes=-0",      // Zero suffix length.
			"bytes=abc",     // Not a range at all.
			"bytes=",        // Empty specifier.
			"bytes=-",       // No positions.
			"bytes=10-5",    // The first byte position exceeds the last one.
			"bytes=0-5,7-9", // Multipart ranges are not supported.
			"items=0-5",     // Unknown unit.
		}

		for _, rangeParam := range ranges {
			t.Run(rangeParam, func(t *testing.T) {
				doRangeRequest(t, sniffedID, rangeParam, http.StatusRequestedRangeNotSatisfiable)
			})
		}
	})

	t.Run("by attribute", func(t *testing.T) {
		request, err := http.NewRequest(http.MethodGet, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_attribute/"+object.AttributeFileName+"/new-get-obj-ranges-typed?"+query.Encode(), nil)
		require.NoError(t, err)
		request.Header.Set("Authorization", "Bearer "+bearer.Token)
		request.Header.Set("Range", "bytes=-5")

		headers, payload := doRequest(t, httpClient, request, http.StatusPartialContent, nil)
		require.Equal(t, content[7:], payload)
		require.Equal(t, fmt.Sprintf("bytes 7-11/%d", len(content)), headers.Get("Content-Range"))
	})
}

func restNewObjectGetByAttributeSessionV2(ctx context.Context, t *testing.T, p *pool.Pool, cnrID cid.ID, signer, signerForToken user.Signer) {
	var (
		ownerID    = signer.UserID()
		gateUserID = gateMetadataID(ctx, t)
	)

	tokenRequest := apiserver.SessionTokenV2Request{
		Contexts: []apiserver.TokenContext{{ContainerID: cnrID.String(), Verbs: []apiserver.TokenVerb{"OBJECT_GET", "OBJECT_HEAD", "OBJECT_SEARCH"}}},
		Issuer:   ownerID.String(),
		Targets:  []string{gateUserID.String()},
	}

	httpClient := defaultHTTPClient()
	signedToken := getSignedSessionToken(ctx, t, tokenRequest, httpClient, signerForToken)

	var (
		content      = []byte(randomString())
		fileNameAttr = randomString()
		createTS     = time.Now().Unix()
		attrKey      = randomString()
		attrValue    = randomString()
		attributes   = map[string]string{
			object.AttributeFileName:  fileNameAttr,
			object.AttributeTimestamp: strconv.FormatInt(createTS, 10),
			attrKey:                   attrValue,
		}
	)

	t.Run("get", func(t *testing.T) {
		objID := createObject(ctx, t, p, &ownerID, cnrID, attributes, content, signer)

		request, err := http.NewRequest(http.MethodGet, testHost+"/v1/objects/"+cnrID.EncodeToString()+"/by_attribute/"+object.AttributeFileName+"/"+fileNameAttr, nil)
		require.NoError(t, err)

		prepareSessionV2Headers(request.Header, signedToken)

		status := http.StatusOK
		headers, rawPayload := doRequest(t, httpClient, request, status, nil)

		require.NotEmpty(t, headers)

		for key, vals := range headers {
			require.Len(t, vals, 1)

			switch key {
			case "X-Attributes-Base64":
				customAttr := decodeXAttributes(t, vals[0])
				require.Equal(t, fileNameAttr, customAttr[object.AttributeFileName])
				require.Equal(t, attrValue, customAttr[attrKey])
				require.Equal(t, strconv.FormatInt(createTS, 10), customAttr[object.AttributeTimestamp])
			case "Content-Disposition":
				require.Equal(t, "inline; filename="+fileNameAttr, vals[0])
			case "X-Object-Id":
				require.Equal(t, objID.String(), vals[0])
			case "Last-Modified":
				require.Equal(t, time.Unix(createTS, 0).UTC().Format(http.TimeFormat), vals[0])
			case "X-Owner-Id":
				require.Equal(t, signer.UserID().String(), vals[0])
			case "X-Container-Id":
				require.Equal(t, cnrID.String(), vals[0])
			case "Content-Length":
				require.Equal(t, strconv.Itoa(len(content)), vals[0])
			case "Content-Type":
				require.Equal(t, "text/plain; charset=utf-8", vals[0])
			case "Date":
				tm, err := time.ParseInLocation(http.TimeFormat, vals[0], time.UTC)
				require.NoError(t, err)
				require.GreaterOrEqual(t, tm.Unix(), createTS)
			case "Access-Control-Allow-Origin":
				require.Equal(t, "*", vals[0])
			}
		}

		require.Equal(t, content, rawPayload)
	})
}

func restSetContainerAttribute(ctx context.Context, t *testing.T, p *pool.Pool, signer, signerForToken user.Signer) {
	var (
		ownerID    = signer.UserID()
		gateUserID = gateMetadataID(ctx, t)
		cnrID      = createContainer(ctx, t, p, ownerID, containerName, signer)

		tokenRequest = apiserver.SessionTokenV2Request{
			Contexts: []apiserver.TokenContext{
				{
					ContainerID: cnrID.String(),
					Verbs:       []apiserver.TokenVerb{"CONTAINER_SET_ATTRIBUTE", "CONTAINER_REMOVE_ATTRIBUTE"},
				},
			},
			Issuer:  ownerID.String(),
			Targets: []string{gateUserID.String()},
		}

		httpClient  = defaultHTTPClient()
		signedToken = getSignedSessionToken(ctx, t, tokenRequest, httpClient, signerForToken)
	)

	t.Run("set attribute failed", func(t *testing.T) {
		t.Run("empty value", func(t *testing.T) {
			requestSetContainerAttribute(t, signedToken, cnrID, "attributeName", nil, http.StatusBadRequest)
		})
		t.Run("__NEOFS__LOCK_UNTIL, non int", func(t *testing.T) {
			requestSetContainerAttribute(t, signedToken, cnrID, "__NEOFS__LOCK_UNTIL", []byte("abc"), http.StatusBadRequest)
		})
		t.Run("S3_TAGS, non json", func(t *testing.T) {
			requestSetContainerAttribute(t, signedToken, cnrID, "S3_TAGS", []byte("abc"), http.StatusBadRequest)
		})
		t.Run("S3_SETTINGS, non json", func(t *testing.T) {
			requestSetContainerAttribute(t, signedToken, cnrID, "S3_SETTINGS", []byte("abc"), http.StatusBadRequest)
		})
		t.Run("S3_NOTIFICATIONS, non json", func(t *testing.T) {
			requestSetContainerAttribute(t, signedToken, cnrID, "S3_NOTIFICATIONS", []byte("abc"), http.StatusBadRequest)
		})
	})

	t.Run("__NEOFS__LOCK_UNTIL", func(t *testing.T) {
		var (
			timeout = 2 * time.Second
			ts      = time.Now().Add(timeout)
			v       = strconv.FormatInt(ts.Unix(), 10)
		)

		requestSetContainerAttribute(t, signedToken, cnrID, "__NEOFS__LOCK_UNTIL", []byte(v), http.StatusOK)
		cnrInfo := requestGetContainer(ctx, t, cnrID)
		require.NotNil(t, cnrInfo)
		require.Contains(t, cnrInfo.Attributes, apiserver.Attribute{Key: "__NEOFS__LOCK_UNTIL", Value: v})

		t.Run("remove", func(t *testing.T) {
			// 20 sec => max block time in AIO.
			time.Sleep(timeout + 20*time.Second)

			requestRemoveContainerAttribute(t, signedToken, cnrID, "__NEOFS__LOCK_UNTIL", http.StatusOK)
			cnrInfo = requestGetContainer(ctx, t, cnrID)
			require.NotNil(t, cnrInfo)
			require.NotContains(t, cnrInfo.Attributes, apiserver.Attribute{Key: "__NEOFS__LOCK_UNTIL", Value: v})
		})
	})

	for _, attrName := range []string{"S3_TAGS", "S3_SETTINGS", "S3_NOTIFICATIONS"} {
		t.Run(attrName, func(t *testing.T) {
			var tags = map[string]string{randomString(): randomString(), randomString(): randomString()}

			tagsBts, err := json.Marshal(tags)
			require.NoError(t, err)

			t.Run("remove", func(t *testing.T) {
				requestSetContainerAttribute(t, signedToken, cnrID, attrName, tagsBts, http.StatusOK)
				cnrInfo := requestGetContainer(ctx, t, cnrID)
				require.NotNil(t, cnrInfo)
				require.Contains(t, cnrInfo.Attributes, apiserver.Attribute{Key: attrName, Value: string(tagsBts)})
			})
		})
	}
}

func requestSetContainerAttribute(t *testing.T, signedToken string, cnrID cid.ID, attrName string, value []byte, expectedCode int) {
	request, err := http.NewRequest(http.MethodPut, testHost+"/v1/containers/"+cnrID.EncodeToString()+"/attributes/"+attrName, bytes.NewReader(value))
	require.NoError(t, err)

	httpClient := defaultHTTPClient()
	prepareSessionV2Headers(request.Header, signedToken)

	doRequest(t, httpClient, request, expectedCode, nil)
}

func requestRemoveContainerAttribute(t *testing.T, signedToken string, cnrID cid.ID, attrName string, expectedCode int) {
	request, err := http.NewRequest(http.MethodDelete, testHost+"/v1/containers/"+cnrID.EncodeToString()+"/attributes/"+attrName, nil)
	require.NoError(t, err)

	httpClient := defaultHTTPClient()
	prepareSessionV2Headers(request.Header, signedToken)

	doRequest(t, httpClient, request, expectedCode, nil)
}

func requestGetContainer(ctx context.Context, t *testing.T, cnrID cid.ID) *apiserver.ContainerInfo {
	httpClient := &http.Client{Timeout: 5 * time.Second}
	request, err := http.NewRequest(http.MethodGet, testHost+"/v1/containers/"+cnrID.EncodeToString(), nil)
	require.NoError(t, err)
	request = request.WithContext(ctx)

	cnrInfo := &apiserver.ContainerInfo{}
	doRequest(t, httpClient, request, http.StatusOK, cnrInfo)

	return cnrInfo
}

func getObjectCreateTimestamp(ctx context.Context, t *testing.T, clientPool *pool.Pool, CID cid.ID, id oid.ID, signer user.Signer) string {
	var prm client.PrmObjectGet
	res, payloadReader, err := clientPool.ObjectGetInit(ctx, CID, id, signer, prm)
	require.NoError(t, err)

	payload := bytes.NewBuffer(nil)
	_, err = io.Copy(payload, payloadReader)
	require.NoError(t, err)

	for _, attribute := range res.Attributes() {
		if attribute.Key() == object.AttributeTimestamp {
			return attribute.Value()
		}
	}
	return ""
}

func v2AuthSessionToken(ctx context.Context, t *testing.T) {
	originKey, err := keys.NewPrivateKeyFromHex(devenvPrivateKey)
	require.NoError(t, err)

	originSigner := user.NewAutoIDSigner(originKey.PrivateKey)
	ownerID := originSigner.UserID()

	cnrIDStr := "9JCbLjeipa75ymzkcyDpocWyFjmsTuYjGw8aSdJKxUn7"
	cnrID, err := cid.DecodeString(cnrIDStr)
	require.NoError(t, err)

	key, err := keys.NewPrivateKey()
	require.NoError(t, err)
	signer := user.NewAutoIDSigner(key.PrivateKey)
	targetID := user.NewFromScriptHash(signer.UserID().ScriptHash())

	t.Run("ok", func(t *testing.T) {
		var (
			originToken session.Token
			now         = time.Now().Add(-10 * time.Second)
		)

		originToken.SetNbf(now)
		originToken.SetIat(now)
		originToken.SetExp(now.Add(24 * time.Hour))
		originToken.SetIssuer(ownerID)
		originToken.SetVersion(session.TokenCurrentVersion)

		c, err := session.NewContext(cnrID, []session.Verb{session.VerbContainerPut})
		require.NoError(t, err)
		var contexts = []session.Context{c}
		err = originToken.SetContexts(contexts)
		require.NoError(t, err)

		var targets = []session.Target{session.NewTargetUser(targetID)}
		err = originToken.SetSubjects(targets)
		require.NoError(t, err)

		err = originToken.Sign(originSigner)
		require.NoError(t, err)

		exp := now.Add(24 * time.Hour).Truncate(time.Second)
		expRfc := exp.Format(time.RFC3339)

		request := apiserver.SessionTokenV2Request{
			Contexts:          []apiserver.TokenContext{{ContainerID: cnrID.String(), Verbs: []apiserver.TokenVerb{"CONTAINER_PUT"}}},
			ExpirationRfc3339: &expRfc,
			Issuer:            signer.UserID().String(),
			Targets:           []string{targetID.String()},
			Origin:            base64.StdEncoding.EncodeToString(originToken.Marshal()),
		}

		httpClient := defaultHTTPClient()
		response := makeV2AuthSessionTokenRequest(ctx, t, request, httpClient, http.StatusOK, "")

		t.Run("stitch session token", func(t *testing.T) {
			signedData, err := base64.StdEncoding.DecodeString(response.Token)
			require.NoError(t, err)

			signed, err := signer.Sign(signedData)
			require.NoError(t, err)

			req := apiserver.CompleteSessionTokenV2Request{
				Key:       base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
				Signature: base64.StdEncoding.EncodeToString(signed),
				Token:     response.Token,
				Scheme:    apiserver.SHA512,
				Lock:      response.Lock,
				Origin:    base64.StdEncoding.EncodeToString(originToken.Marshal()),
			}

			sessionTokenResponse := completeV2AuthSessionTokenRequest(ctx, t, req, httpClient, http.StatusOK, "")
			sessionToken := extractSessionV2Token(t, sessionTokenResponse)

			require.Equal(t, exp, sessionToken.Exp())
			require.True(t, sessionToken.VerifySignature())

			gotOrigin := sessionToken.Origin()
			require.NotNil(t, gotOrigin)
			require.Equal(t, originToken.Marshal(), gotOrigin.Marshal())
		})
	})

	t.Run("expiration timestamp", func(t *testing.T) {
		var (
			now   = time.Now()
			expTs = int(now.Unix() + 3600)
		)

		request := apiserver.SessionTokenV2Request{
			Contexts:            []apiserver.TokenContext{{Verbs: []apiserver.TokenVerb{"OBJECT_PUT"}}},
			ExpirationTimestamp: &expTs,
			Issuer:              ownerID.String(),
			Targets:             []string{targetID.String()},
		}

		httpClient := defaultHTTPClient()
		response := makeV2AuthSessionTokenRequest(ctx, t, request, httpClient, http.StatusOK, "")

		bts, err := base64.StdEncoding.DecodeString(response.Token)
		require.NoError(t, err)

		var st session.Token
		require.NoError(t, st.UnmarshalSignedData(bts))
		require.Equal(t, st.Exp().Unix(), int64(expTs))
	})

	t.Run("expiration duration", func(t *testing.T) {
		var (
			now   = time.Now()
			expTs = "1h"
		)

		request := apiserver.SessionTokenV2Request{
			Contexts:           []apiserver.TokenContext{{Verbs: []apiserver.TokenVerb{"OBJECT_PUT"}}},
			ExpirationDuration: &expTs,
			Issuer:             ownerID.String(),
			Targets:            []string{targetID.String()},
		}

		httpClient := defaultHTTPClient()
		response := makeV2AuthSessionTokenRequest(ctx, t, request, httpClient, http.StatusOK, "")

		bts, err := base64.StdEncoding.DecodeString(response.Token)
		require.NoError(t, err)

		var st session.Token
		require.NoError(t, st.UnmarshalSignedData(bts))
		// Expiration is counted from the real current time, not from the shifted issue time.
		require.GreaterOrEqual(t, st.Exp().Unix(), now.Add(time.Hour).Unix())
		require.LessOrEqual(t, st.Exp().Unix(), now.Add(time.Hour+time.Minute).Unix())
	})

	t.Run("invalid owner", func(t *testing.T) {
		request := apiserver.SessionTokenV2Request{
			Issuer:   "invalid owner",
			Targets:  []string{targetID.String()},
			Contexts: []apiserver.TokenContext{{Verbs: []apiserver.TokenVerb{"OBJECT_PUT"}}},
		}

		httpClient := defaultHTTPClient()
		makeV2AuthSessionTokenRequest(ctx, t, request, httpClient, http.StatusBadRequest, "invalid owner")
	})

	t.Run("zero targets", func(t *testing.T) {
		request := apiserver.SessionTokenV2Request{
			Issuer:   ownerID.String(),
			Targets:  []string{},
			Contexts: []apiserver.TokenContext{{Verbs: []apiserver.TokenVerb{"OBJECT_PUT"}}},
		}

		httpClient := defaultHTTPClient()
		makeV2AuthSessionTokenRequest(ctx, t, request, httpClient, http.StatusBadRequest, "at least one target required")
	})

	t.Run("both targets empty", func(t *testing.T) {
		request := apiserver.SessionTokenV2Request{
			Issuer:   ownerID.String(),
			Targets:  []string{""},
			Contexts: []apiserver.TokenContext{{Verbs: []apiserver.TokenVerb{"OBJECT_PUT"}}},
		}

		httpClient := defaultHTTPClient()
		makeV2AuthSessionTokenRequest(ctx, t, request, httpClient, http.StatusBadRequest, "either owner or nns name must be set")
	})

	t.Run("zero contexts", func(t *testing.T) {
		request := apiserver.SessionTokenV2Request{
			Issuer:   ownerID.String(),
			Targets:  []string{targetID.String()},
			Contexts: []apiserver.TokenContext{},
		}

		httpClient := defaultHTTPClient()
		makeV2AuthSessionTokenRequest(ctx, t, request, httpClient, http.StatusBadRequest, "at least one context required")
	})

	t.Run("zero verbs", func(t *testing.T) {
		request := apiserver.SessionTokenV2Request{
			Issuer:   ownerID.String(),
			Targets:  []string{targetID.String()},
			Contexts: []apiserver.TokenContext{{ContainerID: cnrIDStr}},
		}

		httpClient := defaultHTTPClient()
		makeV2AuthSessionTokenRequest(ctx, t, request, httpClient, http.StatusBadRequest, "zero verbs")
	})

	t.Run("invalid verb", func(t *testing.T) {
		request := apiserver.SessionTokenV2Request{
			Issuer:   ownerID.String(),
			Targets:  []string{targetID.String()},
			Contexts: []apiserver.TokenContext{{Verbs: []apiserver.TokenVerb{"invalid"}}},
		}

		httpClient := defaultHTTPClient()
		makeV2AuthSessionTokenRequest(ctx, t, request, httpClient, http.StatusBadRequest, "value is not one of the allowed values")
	})

	t.Run("invalid expiration", func(t *testing.T) {
		exp := time.Now().Add(-time.Hour).Format(time.RFC3339)
		request := apiserver.SessionTokenV2Request{
			Issuer:            ownerID.String(),
			Targets:           []string{targetID.String()},
			Contexts:          []apiserver.TokenContext{{Verbs: []apiserver.TokenVerb{"OBJECT_PUT"}}},
			ExpirationRfc3339: &exp,
		}

		httpClient := defaultHTTPClient()
		makeV2AuthSessionTokenRequest(ctx, t, request, httpClient, http.StatusBadRequest, "invalid expiration")
	})

	t.Run("different contexts with one container", func(t *testing.T) {
		request := apiserver.SessionTokenV2Request{
			Issuer:  ownerID.String(),
			Targets: []string{targetID.String()},
			Contexts: []apiserver.TokenContext{
				{ContainerID: cnrIDStr, Verbs: []apiserver.TokenVerb{"OBJECT_PUT"}},
				{ContainerID: cnrIDStr, Verbs: []apiserver.TokenVerb{"OBJECT_DELETE"}},
			},
		}

		httpClient := defaultHTTPClient()
		makeV2AuthSessionTokenRequest(ctx, t, request, httpClient, http.StatusBadRequest, "two different contexts have the same container")
	})
}

func extractSessionV2Token(t *testing.T, token apiserver.BinarySessionV2) session.Token {
	bts, err := base64.StdEncoding.DecodeString(token.Token)
	require.NoError(t, err)

	lock := bts[:sessionLockSize]

	var st session.Token
	err = st.Unmarshal(bts[sessionLockSize:])
	require.NoError(t, err)

	lockHash := sha256.Sum256(lock)
	require.True(t, bytes.Equal(lockHash[:], st.AppData()))

	return st
}

func makeV2AuthSessionTokenRequest(ctx context.Context, t *testing.T, req apiserver.SessionTokenV2Request, httpClient *http.Client, expectedCode int, expecterError string) apiserver.SessionTokenv2Response {
	data, err := json.Marshal(req)
	require.NoError(t, err)

	request, err := http.NewRequest(http.MethodPost, testHost+"/v2/auth/session", bytes.NewReader(data))
	require.NoError(t, err)
	request = request.WithContext(ctx)
	request.Header.Add("Content-Type", "application/json")

	var stokenResp apiserver.SessionTokenv2Response
	_, body := doRequest(t, httpClient, request, expectedCode, &stokenResp)
	if expecterError != "" {
		require.True(t, strings.Contains(string(body), expecterError))
	}

	return stokenResp
}

func completeV2AuthSessionTokenRequest(ctx context.Context, t *testing.T, req apiserver.CompleteSessionTokenV2Request, httpClient *http.Client, expectedCode int, expecterError string) apiserver.BinarySessionV2 {
	data, err := json.Marshal(req)
	require.NoError(t, err)

	request, err := http.NewRequest(http.MethodPost, testHost+"/v2/auth/session/complete", bytes.NewReader(data))
	require.NoError(t, err)
	request = request.WithContext(ctx)
	request.Header.Add("Content-Type", "application/json")

	var stokenResp apiserver.BinarySessionV2
	_, body := doRequest(t, httpClient, request, expectedCode, &stokenResp)
	if expecterError != "" {
		require.True(t, strings.Contains(string(body), expecterError))
	}

	return stokenResp
}

func gateMetadata(_ context.Context, t *testing.T) {
	request, err := http.NewRequest(http.MethodGet, testHost+"/v1/gateway", nil)
	require.NoError(t, err)

	var response apiserver.GatewayMetadataResponse

	httpClient := defaultHTTPClient()
	doRequest(t, httpClient, request, http.StatusOK, &response)

	require.NotEmpty(t, response.Address)

	var id user.ID
	err = id.DecodeString(response.Address)
	require.NoError(t, err)
}

func gateMetadataID(_ context.Context, t *testing.T) user.ID {
	request, err := http.NewRequest(http.MethodGet, testHost+"/v1/gateway", nil)
	require.NoError(t, err)

	var response apiserver.GatewayMetadataResponse

	httpClient := defaultHTTPClient()
	doRequest(t, httpClient, request, http.StatusOK, &response)

	require.NotEmpty(t, response.Address)

	var id user.ID
	err = id.DecodeString(response.Address)
	require.NoError(t, err)

	return id
}

func getSignedSessionToken(ctx context.Context, t *testing.T, req apiserver.SessionTokenV2Request, httpClient *http.Client, signer neofscrypto.Signer) string {
	response := makeV2AuthSessionTokenRequest(ctx, t, req, httpClient, http.StatusOK, "")

	signedData, err := base64.StdEncoding.DecodeString(response.Token)
	require.NoError(t, err)

	signed, err := signer.Sign(signedData)
	require.NoError(t, err)

	var pubKeyBts = make([]byte, signer.Public().MaxEncodedSize())
	signer.Public().Encode(pubKeyBts)

	req2 := apiserver.CompleteSessionTokenV2Request{
		Key:       base64.StdEncoding.EncodeToString(pubKeyBts),
		Signature: base64.StdEncoding.EncodeToString(signed),
		Token:     response.Token,
		Scheme:    apiserver.SHA512,
		Lock:      response.Lock,
	}

	sessionTokenResponse := completeV2AuthSessionTokenRequest(ctx, t, req2, httpClient, http.StatusOK, "")
	st := extractSessionV2Token(t, sessionTokenResponse)

	require.True(t, st.VerifySignature())

	// Token + lock.
	return sessionTokenResponse.Token
}

func randomString() string {
	return strconv.FormatInt(time.Now().UnixNano(), 16)
}

func v2AuthBearer2(ctx context.Context, t *testing.T, issuer user.ID, objID oid.ID, owner user.ID) bearer.Token {
	var (
		ownerIDstr = owner.String()
		exp        = 12

		bearerRequest = apiserver.FormBearerRequest{
			Issuer: issuer.String(),
			Owner:  &ownerIDstr,
			Records: []apiserver.Record{
				{
					Operation: apiserver.GET,
					Action:    apiserver.ALLOW,
					Filters: []apiserver.Filter{
						{
							HeaderType: "OBJECT",
							Key:        "$Object:objectID",
							MatchType:  "STRING_EQUAL",
							Value:      objID.String(),
						},
					},
					Targets: []apiserver.Target{{
						Accounts: []string{ownerIDstr},
					}},
				},
				{
					Operation: apiserver.HEAD,
					Action:    apiserver.ALLOW,
					Filters: []apiserver.Filter{
						{
							HeaderType: "OBJECT",
							Key:        "$Object:objectID",
							MatchType:  "STRING_EQUAL",
							Value:      objID.String(),
						},
					},
					Targets: []apiserver.Target{{
						Accounts: []string{ownerIDstr},
					}},
				},
			},
			Lifetime: &exp,
		}
	)

	httpClient := defaultHTTPClient()
	bt := makeV2AuthBearerRequest(ctx, t, bearerRequest, httpClient)

	completeBearerRequest := apiserver.CompleteUnsignedBearerTokenRequest{
		Key:       bt.Key,
		Signature: bt.Signature,
		Token:     bt.Token,
		Scheme:    apiserver.SHA512,
	}

	bts, err := json.Marshal(completeBearerRequest)
	require.NoError(t, err)

	request, err := http.NewRequest(http.MethodPost, testHost+"/v2/auth/bearer/complete", bytes.NewReader(bts))
	require.NoError(t, err)
	request.Header.Add("Content-Type", "application/json")

	var resp apiserver.BinaryBearer
	doRequest(t, httpClient, request, http.StatusOK, &resp)

	tokenBts, err := base64.StdEncoding.DecodeString(resp.Token)
	require.NoError(t, err)

	var bToken bearer.Token
	require.NoError(t, bToken.Unmarshal(tokenBts))
	require.True(t, bToken.VerifySignature())

	return bToken
}
