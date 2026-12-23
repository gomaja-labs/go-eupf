// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
// Copyright 2026 the go-eupf authors

package rest

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"

	"github.com/gin-gonic/gin"
	"github.com/gomaja-labs/go-eupf/cmd/config"
	"github.com/gomaja-labs/go-eupf/cmd/core"
	"github.com/gomaja-labs/go-eupf/cmd/ebpf"
	"github.com/gomaja-labs/go-eupf/cmd/server"
	"github.com/mitchellh/mapstructure"
)

// DisplayConfig godoc
//
//	@Summary		Display configuration
//	@Description	Display configuration
//	@Tags			Configuration
//	@Produce		json
//	@Success		200	{object}	config.UpfConfig
//	@Router			/config [get]
func (h *ApiHandler) displayConfig(c *gin.Context) {
	h.cfgMu.RLock()
	snapshot := h.Cfg.Clone()
	h.cfgMu.RUnlock()
	c.IndentedJSON(http.StatusOK, snapshot)
}

// EditLoggingLevelConfig godoc
//
//	@Summary Update logging level
//	@Description Update the log level (debug, info, warn, error, etc.)
//	@Tags Configuration
//	@Accept json
//	@Produce json
//	@Param config body LoggingLevelConfig true "Logging level config"
//	@Success 200 {object} map[string]string
//	@Failure 400 {object} map[string]string
//	@Failure 500 {object} map[string]string
//	@Failure 503 {object} map[string]string
//	@Failure 413 "Request body exceeds 64 KiB"
//	@Router /config/logging_level [post]
func (h *ApiHandler) editLoggingLevelConfig(c *gin.Context) {
	h.editSection(c, &LoggingLevelConfig{})
}

// EditLoggingCallerConfig godoc
//
//	@Summary Update logging caller info
//	@Description Enable or disable function caller information in logs
//	@Tags Configuration
//	@Accept json
//	@Produce json
//	@Param config body LoggingCallerConfig true "Logging caller configuration"
//	@Success 200 {object} map[string]string
//	@Failure 400 {object} map[string]string
//	@Failure 500 {object} map[string]string
//	@Failure 503 {object} map[string]string
//	@Failure 413 "Request body exceeds 64 KiB"
//	@Router /config/logging_caller [post]
func (h *ApiHandler) editLoggingCallerConfig(c *gin.Context) {
	h.editSection(c, &LoggingCallerConfig{})
}

// EditDataPlaneConfig godoc
//
//	@Summary Update dataplane eBPF interfaces
//	@Description Bind network interfaces for eBPF dataplane processing
//	@Tags Configuration
//	@Accept json
//	@Produce json
//	@Param config body DataPlaneEbpfConfig true "Dataplane eBPF configuration"
//	@Success 200 {object} map[string]string
//	@Failure 400 {object} map[string]string
//	@Failure 409 {object} map[string]string
//	@Failure 500 {object} map[string]string
//	@Failure 503 {object} map[string]string
//	@Failure 413 "Request body exceeds 64 KiB"
//	@Router /config/dataplane_ebpf [post]
func (h *ApiHandler) editDataPlaneConfig(c *gin.Context) {
	h.editSection(c, &DataPlaneEbpfConfig{})
}

// EditDataPlaneAddressesConfig godoc
//
//	@Summary Update dataplane N3 and N9 addresses
//	@Description Update IP addresses for N3 and N9 interfaces
//	@Tags Configuration
//	@Accept json
//	@Produce json
//	@Param config body DataPlaneAddressesConfig true "Dataplane addresses configuration"
//	@Success 200 {object} map[string]string
//	@Failure 400 {object} map[string]string
//	@Failure 500 {object} map[string]string
//	@Failure 503 {object} map[string]string
//	@Failure 413 "Request body exceeds 64 KiB"
//	@Router /config/dataplane_addresses [post]
func (h *ApiHandler) editDataPlaneAddressesConfig(c *gin.Context) {
	h.editSection(c, &DataPlaneAddressesConfig{})
}

// EditPFCPN4Config godoc
//
//	@Summary Update N4 PFCP connection settings
//	@Description Update local and remote node information for PFCP N4 connection
//	@Tags Configuration
//	@Accept json
//	@Produce json
//	@Param config body PFCPN4Config true "PFCP N4 connection configuration"
//	@Success 200 {object} map[string]string
//	@Failure 400 {object} map[string]string
//	@Failure 500 {object} map[string]string
//	@Failure 503 {object} map[string]string
//	@Failure 413 "Request body exceeds 64 KiB"
//	@Router /config/pfcp_n4 [post]
func (h *ApiHandler) editPFCPN4Config(c *gin.Context) {
	h.editSection(c, &PFCPN4Config{})
}

// EditPFCPSxaConfig godoc
//
//	@Summary Update Sxa PFCP connection settings
//	@Description Update local and remote node information for PFCP Sxa connection
//	@Tags Configuration
//	@Accept json
//	@Produce json
//	@Param config body PFCPSxaConfig true "PFCP Sxa connection configuration"
//	@Success 200 {object} map[string]string
//	@Failure 400 {object} map[string]string
//	@Failure 500 {object} map[string]string
//	@Failure 503 {object} map[string]string
//	@Failure 413 "Request body exceeds 64 KiB"
//	@Router /config/pfcp_sxa [post]
func (h *ApiHandler) editPFCPSxaConfig(c *gin.Context) {
	h.editSection(c, &PFCPSxaConfig{})
}

// EditPFCPSxbConfig godoc
//
//	@Summary Update Sxb PFCP connection settings
//	@Description Update local and remote node information for PFCP Sxb connection
//	@Tags Configuration
//	@Accept json
//	@Produce json
//	@Param config body PFCPSxbConfig true "PFCP Sxb connection configuration"
//	@Success 200 {object} map[string]string
//	@Failure 400 {object} map[string]string
//	@Failure 500 {object} map[string]string
//	@Failure 503 {object} map[string]string
//	@Failure 413 "Request body exceeds 64 KiB"
//	@Router /config/pfcp_sxb [post]
func (h *ApiHandler) editPFCPSxbConfig(c *gin.Context) {
	h.editSection(c, &PFCPSxbConfig{})
}

// EditPFCPTimersConfig godoc
//
//	@Summary Update PFCP timers settings
//	@Description Update heartbeat and association setup timeout values
//	@Tags Configuration
//	@Accept json
//	@Produce json
//	@Param config body PFCPTimersConfig true "PFCP timers configuration"
//	@Success 200 {object} map[string]string
//	@Failure 400 {object} map[string]string
//	@Failure 500 {object} map[string]string
//	@Failure 503 {object} map[string]string
//	@Failure 413 "Request body exceeds 64 KiB"
//	@Router /config/pfcp_timers [post]
func (h *ApiHandler) editPFCPTimersConfig(c *gin.Context) {
	h.editSection(c, &PFCPTimersConfig{})
}

// EditGTPPathConfig godoc
//
//	@Summary Update GTP path configuration
//	@Description Update GTP peers and echo interval
//	@Tags Configuration
//	@Accept json
//	@Produce json
//	@Param config body GTPPathConfig true "GTP path configuration"
//	@Success 200 {object} map[string]string
//	@Failure 400 {object} map[string]string
//	@Failure 500 {object} map[string]string
//	@Failure 503 {object} map[string]string
//	@Failure 413 "Request body exceeds 64 KiB"
//	@Router /config/gtp_path [post]
func (h *ApiHandler) editGTPPathConfig(c *gin.Context) {
	h.editSection(c, &GTPPathConfig{})
}

func (h *ApiHandler) editSection(c *gin.Context, section any) {
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, server.MaxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.Status(http.StatusRequestEntityTooLarge)
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "cannot read configuration"})
		return
	}
	if err := decodeSection(body, section); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if _, _, err := h.validatedEdit(section); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	status, err := h.applySection(c.Request.Context(), section)
	if err != nil {
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(status, gin.H{"message": "OK"})
}

// All editable sections are flat objects containing scalars or string lists.
// Check decoded names before encoding/json can fold case or overwrite an
// earlier value (RFC 8259 §§4, 8.3). Every section replaces all its fields.
func decodeSection(body []byte, section any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("expected a configuration object")
	}
	typ := reflect.TypeOf(section).Elem()
	missing := make(map[string]bool, typ.NumField())
	for field := range typ.Fields() {
		missing[field.Tag.Get("json")] = true
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := tok.(string)
		if !ok || !missing[name] {
			return fmt.Errorf("unknown or duplicate field %q", name)
		}
		delete(missing, name)
		value, err := dec.Token()
		if err != nil {
			return err
		}
		switch value {
		case nil:
			return fmt.Errorf("%s is required and must not be null", name)
		case json.Delim('{'):
			return fmt.Errorf("unexpected object for %s", name)
		case json.Delim('['):
			for dec.More() {
				item, err := dec.Token()
				if err != nil {
					return err
				}
				if _, ok := item.(string); !ok {
					return fmt.Errorf("%s must contain strings", name)
				}
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("expected a single configuration object")
	}
	for name := range missing {
		return fmt.Errorf("%s is required and must not be null", name)
	}
	strict := json.NewDecoder(bytes.NewReader(body))
	strict.DisallowUnknownFields()
	return strict.Decode(section)
}

// Revalidate against the latest snapshot after waiting for any intervening
// edit. Only this transaction holds editMu, never the request or response I/O.
func (h *ApiHandler) applySection(ctx context.Context, section any) (int, error) {
	// Resolve connectors before taking editMu. Publication and persistence
	// still use the same serialized transaction as other configuration edits.
	var apply func(func() error) error
	var err error
	switch v := section.(type) {
	case *PFCPN4Config:
		apply, err = core.PreparePFCPUpdate(h.pfcpSrv, core.N4PFCPKeyName, v.PFCPAddress, v.PFCPNodeID, v.PFCPRemoteNode)
	case *PFCPSxaConfig:
		apply, err = core.PreparePFCPUpdate(h.pfcpSrv, core.SxaPFCPKeyName, v.SXAAddress, v.SXANodeID, v.SXARemoteNode)
	case *PFCPSxbConfig:
		apply, err = core.PreparePFCPUpdate(h.pfcpSrv, core.SxbPFCPKeyName, v.SXBAddress, v.SXBNodeID, v.SXBRemoteNode)
	}
	if errors.Is(err, core.ErrNonePFCPConn) {
		return http.StatusBadRequest, err
	}
	if err != nil {
		return http.StatusInternalServerError, err
	}
	h.editMu.Lock()
	defer h.editMu.Unlock()
	if h.stopping.Load() || ctx.Err() != nil {
		return http.StatusServiceUnavailable, errors.New("configuration edit canceled")
	}
	next, keys, err := h.validatedEdit(section)
	if err != nil {
		return http.StatusBadRequest, err
	}
	persist := func() error {
		if err := next.UpdateFile(keys); err != nil {
			return err
		}
		h.cfgMu.Lock()
		*h.Cfg = *next
		h.cfgMu.Unlock()
		return nil
	}
	if apply != nil {
		if err := apply(persist); err != nil {
			return http.StatusInternalServerError, err
		}
		return http.StatusOK, nil
	}
	switch v := section.(type) {
	case *LoggingLevelConfig:
		if err := core.UpdateLogLevel(v.LoggingLevel); err != nil {
			return http.StatusBadRequest, err
		}
	case *LoggingCallerConfig:
		core.UpdateLogCaller(v.LoggingCaller)
	case *DataPlaneEbpfConfig:
		if h.Cfg.XDPAttachMode != v.XDPAttachMode && h.BpfObjects.HasDataPlaneLinks(h.Links) {
			return http.StatusConflict, errors.New("remove active interfaces before changing xdp_attach_mode")
		}
		if err := core.BindDataPlaneInterfacesContext(ctx, h.BpfObjects, h.Links, v.InterfaceName, v.XDPAttachMode); err != nil {
			if ctx.Err() != nil {
				return http.StatusServiceUnavailable, err
			}
			return http.StatusInternalServerError, err
		}
	case *DataPlaneAddressesConfig:
		if err := h.applyAddresses(next); err != nil {
			return http.StatusInternalServerError, err
		}
	case *PFCPTimersConfig:
		core.UpdateAssociationSetupTimeout(h.pfcpSrv, v.AssociationSetupTimeout)
		core.UpdateHeartbeatTimeout(h.pfcpSrv, v.HeartbeatTimeout)
	case *GTPPathConfig:
		core.UpdateGTPManager(h.GtpPathManager, v.GtpPeer, v.GtpEchoInterval)
	default:
		return http.StatusBadRequest, errors.New("unknown configuration section")
	}
	if err := persist(); err != nil {
		return http.StatusInternalServerError, fmt.Errorf("runtime edit applied but persistence failed: %w", err)
	}
	return http.StatusOK, nil
}

func (h *ApiHandler) applyAddresses(next *config.UpfConfig) error {
	if h.BpfObjects == nil || h.GtpPathManager == nil {
		return errors.New("dataplane unavailable")
	}
	var dataplane ebpf.IpEntrypointDataplaneConfig
	if err := h.BpfObjects.GlobalConfig.Get(&dataplane); err != nil {
		return err
	}
	dataplane.N3Ipv4Address = binary.LittleEndian.Uint32(net.ParseIP(next.N3Address).To4())
	dataplane.N9Ipv4Address = binary.LittleEndian.Uint32(net.ParseIP(next.N9Address).To4())
	if err := h.BpfObjects.GlobalConfig.Set(dataplane); err != nil {
		return err
	}
	return core.UpdateDataPlaneAddresses(h.pfcpSrv, h.GtpPathManager, next)
}

// validatedEdit applies only submitted keys to a separate configuration, then
// runs the same validator as startup before any runtime or persistence change.
func (h *ApiHandler) validatedEdit(data any) (*config.UpfConfig, map[string]interface{}, error) {
	h.cfgMu.RLock()
	next := h.Cfg.Clone()
	h.cfgMu.RUnlock()
	cfgs := make(map[string]interface{})
	val := reflect.ValueOf(data)
	if val.Kind() == reflect.Pointer {
		val = val.Elem()
	}
	if val.Kind() != reflect.Struct {
		return nil, nil, fmt.Errorf("input must be a struct")
	}
	for i := 0; i < val.NumField(); i++ {
		key := val.Type().Field(i).Tag.Get("json")
		if key != "" && key != "-" {
			cfgs[key] = val.Field(i).Interface()
		}
	}
	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{Result: &next, WeaklyTypedInput: true, ZeroFields: true})
	if err != nil {
		return nil, nil, fmt.Errorf("create config decoder: %w", err)
	}
	if err := decoder.Decode(cfgs); err != nil {
		return nil, nil, fmt.Errorf("decode configuration edit: %w", err)
	}
	if _, changed := cfgs["n3_address"]; changed {
		next.RefreshDerivedAdvertisedAddresses()
	}
	if err := next.Validate(); err != nil {
		return nil, nil, err
	}
	return &next, cfgs, nil
}
