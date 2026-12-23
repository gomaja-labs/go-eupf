// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package rest

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/cilium/ebpf/link"
	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/core"
	_ "github.com/gomaja-labs/go-eupf/cmd/docs"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-eupf/cmd/server"
	"github.com/rs/zerolog/log"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	swaggerFiles "github.com/swaggo/files"
	ginSwagger "github.com/swaggo/gin-swagger"
)

//	@BasePath	/api/v1
// @Accept json
// @Produce json
// @Schemes http https

//	@contact.name	API Support
//	@contact.url	http://www.swagger.io/support
//	@contact.email	support@swagger.io

//	@license.name	Apache 2.0
//	@license.url	http://www.apache.org/licenses/LICENSE-2.0.html

type ApiHandler struct {
	stopping atomic.Bool
	handlers sync.Mutex
	active   int
	drained  chan struct{}
	// cfgMu protects the API-owned configuration; editMu serializes runtime edits.
	cfgMu             sync.RWMutex
	editMu            sync.Mutex
	BpfObjects        *ebpf.BpfObjects
	pfcpSrv           map[string]*core.PfcpConnection
	ForwardPlaneStats *ebpf.UpfXdpActionStatistic
	Cfg               *config.UpfConfig
	Links             *[]link.Link
	GtpPathManager    *core.GtpPathManager
	requestRelease    func(context.Context) bool
}

func NewApiHandler(
	bpfObjects *ebpf.BpfObjects,
	pfcpSrv map[string]*core.PfcpConnection,
	forwardPlaneStats *ebpf.UpfXdpActionStatistic,
	cfg *config.UpfConfig,
	links *[]link.Link,
	gtpPathManager *core.GtpPathManager,
	requestRelease func(context.Context) bool,
) *ApiHandler {
	snapshot := cfg.Clone()
	return &ApiHandler{
		BpfObjects:        bpfObjects,
		pfcpSrv:           pfcpSrv,
		ForwardPlaneStats: forwardPlaneStats,
		Cfg:               &snapshot,
		Links:             links,
		GtpPathManager:    gtpPathManager,
		requestRelease:    requestRelease,
	}
}

func (h *ApiHandler) GetPFCPSrv() map[string]*core.PfcpConnection {
	return h.pfcpSrv
}

// BeginShutdown closes mutation admission but leaves reads available while
// the control plane releases associations.
func (h *ApiHandler) BeginShutdown() { h.stopping.Store(true) }

// Drain permanently closes both routers to new work. Server.Close can leave a
// handler running, so wait only within the remaining process shutdown budget.
func (h *ApiHandler) Drain(ctx context.Context) error {
	h.BeginShutdown()
	h.handlers.Lock()
	if h.drained == nil {
		h.drained = make(chan struct{})
		if h.active == 0 {
			close(h.drained)
		}
	}
	done, active := h.drained, h.active
	h.handlers.Unlock()
	if active == 0 {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *ApiHandler) serveRequest(c *gin.Context) {
	if c.Request.Method != http.MethodGet && h.stopping.Load() {
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "service shutting down"})
		return
	}
	if !server.CheckBody(c.Writer, c.Request) {
		c.Abort()
		return
	}
	h.handlers.Lock()
	if h.drained != nil || c.Request.Context().Err() != nil || (c.Request.Method != http.MethodGet && h.stopping.Load()) {
		h.handlers.Unlock()
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "service shutting down"})
		return
	}
	h.active++
	h.handlers.Unlock()
	defer func() {
		h.handlers.Lock()
		h.active--
		if h.active == 0 && h.drained != nil {
			close(h.drained)
		}
		h.handlers.Unlock()
	}()
	c.Next()
}

// Panic values and connection errors can include raw URIs (RFC 9110 §§17.8–17.9).
// Only log the route template, never the request, panic value or query.
func recoverRequest(c *gin.Context) {
	defer func() {
		if recover() != nil {
			log.Error().Str("route", c.FullPath()).Msg("HTTP handler panic")
			c.AbortWithStatus(http.StatusInternalServerError)
		}
	}()
	c.Next()
}

func newRouter() *gin.Engine {
	router := gin.New()
	// RFC 9110 §§17.8–17.9: subscriber identifiers occur in query strings.
	router.Use(gin.LoggerWithConfig(gin.LoggerConfig{SkipQueryString: true}), recoverRequest)
	return router
}

func (h *ApiHandler) InitRoutes() *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	router := newRouter()
	if len(h.Cfg.ApiAllowedOrigins) > 0 {
		corsConfig := cors.DefaultConfig()
		corsConfig.ExposeHeaders = []string{nextOffsetHeader}
		corsConfig.AllowOrigins = h.Cfg.ApiAllowedOrigins
		corsConfig.AllowHeaders = []string{"Origin", "Content-Type", "Authorization"}
		router.Use(cors.New(corsConfig))
	}
	token := h.Cfg.ApiToken
	expected := sha256.Sum256([]byte(token))
	router.Use(func(c *gin.Context) {
		if token != "" && (c.Request.Method != http.MethodGet || c.Request.URL.Path != "/api/v1/health") {
			// RFC 9110 sections 11.1 and 11.4: scheme names ignore case;
			// one or more SP characters separate the scheme and credentials.
			scheme, credential, separated := strings.Cut(c.GetHeader("Authorization"), " ")
			credential = strings.TrimLeft(credential, " ")
			supplied := sha256.Sum256([]byte(credential))
			if !separated || !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare(expected[:], supplied[:]) != 1 {
				c.Header("WWW-Authenticate", "Bearer")
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
				return
			}
		}
		c.Next()
	})

	// RFC 9110 section 9.2.1: only unsafe methods can change state. JSON is
	// required even for empty unsafe requests, preventing cross-site simple forms.
	apiHost, _, _ := net.SplitHostPort(h.Cfg.ApiAddress)
	router.Use(func(c *gin.Context) {
		if token == "" && apiHost != "" && !allowedManagementHost(c.Request.Host, apiHost) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "untrusted management Host"})
			return
		}
		switch c.Request.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			typ, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
			if err != nil || typ != "application/json" {
				c.AbortWithStatusJSON(http.StatusUnsupportedMediaType, gin.H{"error": "Content-Type must be application/json"})
				return
			}
		}
		c.Next()
	})

	router.Use(h.serveRequest)
	v1 := router.Group("/api/v1")
	{
		v1.GET("/health", health)

		h.initDefaultRoutes(v1)
	}

	router.GET("/swagger/*any", ginSwagger.WrapHandler(swaggerFiles.Handler))

	return router
}

func (h *ApiHandler) initDefaultRoutes(group *gin.RouterGroup) {

	group.GET("xdp_stats", h.displayXdpStatistics)
	group.GET("packet_stats", h.displayPacketStats)
	group.GET("route_stats", h.displayRouteStats)

	config := group.Group("config")
	{
		config.GET("", h.displayConfig)
		config.POST("/logging_level", h.editLoggingLevelConfig)
		config.POST("/logging_caller", h.editLoggingCallerConfig)
		config.POST("/dataplane_ebpf", h.editDataPlaneConfig)
		config.POST("/dataplane_addresses", h.editDataPlaneAddressesConfig)
		config.POST("/pfcp_n4", h.editPFCPN4Config)
		config.POST("/pfcp_sxa", h.editPFCPSxaConfig)
		config.POST("/pfcp_sxb", h.editPFCPSxbConfig)
		config.POST("/pfcp_timers", h.editPFCPTimersConfig)
		config.POST("/gtp_path", h.editGTPPathConfig)
	}

	pdrMap := group.Group("uplink_pdr_map")
	{
		pdrMap.GET(":id", h.getUplinkPdrValue)
	}

	pdrDownlinkMap := group.Group("downlink_pdr_map")
	{
		pdrDownlinkMap.GET(":id", h.getDownlinkPdrValue)
	}

	qerMap := group.Group("qer_map")
	{
		qerMap.GET("", h.listQerMapContent)
		qerMap.GET(":id", h.getQerValue)
	}

	farMap := group.Group("far_map")
	{
		farMap.GET(":id", h.getFarValue)
	}

	associations := group.Group("pfcp_associations")
	{
		associations.GET("", h.listPfcpAssociations)
		associations.GET("full", h.listPfcpAssociationsFull)
		associations.POST("release", h.pfcpAssociationRelease)
	}

	sessions := group.Group("pfcp_sessions")
	{
		sessions.GET("", h.listPfcpSessionsFiltered)
		sessions.DELETE("", h.deletePfcpSessions)
	}

	subscriberTracing := group.Group("subscriber_trace")
	{
		subscriberTracing.GET("", h.listTraces)
		subscriberTracing.POST("", h.startTrace)
		subscriberTracing.DELETE("", h.stopTrace)
	}
}

func (h *ApiHandler) InitMetricsRoute() *gin.Engine {
	pfcpSrv := h.GetPFCPSrv()
	conns := make([]*core.PfcpConnection, 0, len(pfcpSrv))

	for _, conn := range pfcpSrv {
		conns = append(conns, conn)
	}

	core.RegisterMetrics(*h.ForwardPlaneStats, conns)

	router := newRouter()

	router.Use(h.serveRequest)
	router.GET("/metrics", func() gin.HandlerFunc {
		return func(c *gin.Context) {
			promhttp.Handler().ServeHTTP(c.Writer, c.Request)
		}
	}())

	return router
}

// health reports liveness without disclosing management state.
// @Summary Liveness
// @Produce json
// @Success 200 {string} string "OK"
// @Router /health [get]
func health(c *gin.Context) { c.JSON(http.StatusOK, "OK") }

func allowedManagementHost(authority, configured string) bool {
	host := authority
	if h, _, err := net.SplitHostPort(authority); err == nil {
		host = h
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == strings.TrimSuffix(strings.ToLower(configured), ".") || host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
