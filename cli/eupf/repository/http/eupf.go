package http

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/gomaja-labs/go-eupf/cli/config"
	"github.com/gomaja-labs/go-eupf/cli/domain"
	"github.com/gomaja-labs/go-eupf/cli/eupf/models"
)

type EupfHttpRepository struct {
	client  *resty.Client
	baseURL string
}

func NewEupfHttpRepository(baseURL string, cfg *config.Config) (*EupfHttpRepository, error) {
	client := resty.New().
		SetTimeout(5 * time.Second).
		SetBaseURL(baseURL).
		SetAuthToken(cfg.ApiToken)

	// RFC 9110 section 4.3.4 and Errata 7105: retain SAN identity checks.
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12} // RFC 8996 sections 4 and 5
	if cfg.ApiCABundle != "" {
		data, err := os.ReadFile(cfg.ApiCABundle)
		if err != nil {
			return nil, fmt.Errorf("api_ca_bundle: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("api_ca_bundle contains no CA certificates")
		}
		tlsConfig.RootCAs = roots
	}
	client.SetTLSClientConfig(tlsConfig).SetHeader("Content-Type", "application/json")

	return &EupfHttpRepository{
		client:  client,
		baseURL: baseURL,
	}, nil
}

func (r *EupfHttpRepository) getClient(baseURL string) *resty.Client {
	if baseURL != "" {
		return r.client.Clone().SetBaseURL(baseURL)
	}

	return r.client
}

func buildTraceRequest(client *resty.Client, ctx context.Context, imsi, msisdn *string) (*resty.Request, error) {
	hasIMSI, hasMSISDN := imsi != nil && *imsi != "", msisdn != nil && *msisdn != ""
	if hasIMSI == hasMSISDN {
		return nil, fmt.Errorf("exactly one trace identifier is required")
	}
	req := client.R().SetContext(ctx)
	if hasIMSI {
		return req.SetQueryParam("imsi", *imsi), nil
	}
	return req.SetQueryParam("msisdn", *msisdn), nil
}

func (r *EupfHttpRepository) TraceList(ctx context.Context, baseURL string) ([]domain.TraceRecord, error) {
	return listPages[domain.TraceRecord](ctx, r.getClient(baseURL), "/subscriber_trace", nil)
}

func (r *EupfHttpRepository) StartTrace(ctx context.Context, imsi, msisdn *string, baseURL string) error {
	client := r.getClient(baseURL)
	req, err := buildTraceRequest(client, ctx, imsi, msisdn)
	if err != nil {
		return err
	}

	resp, err := req.Post("/subscriber_trace")
	if err != nil {
		return err
	}

	if resp.IsError() {
		return fmt.Errorf("start trace failed: %s", resp.Status())
	}

	return nil
}

func (r *EupfHttpRepository) StopTrace(ctx context.Context, imsi, msisdn *string, baseURL string) error {
	client := r.getClient(baseURL)
	req, err := buildTraceRequest(client, ctx, imsi, msisdn)
	if err != nil {
		return err
	}

	resp, err := req.Delete("/subscriber_trace")
	if err != nil {
		return err
	}

	if resp.IsError() {
		return fmt.Errorf("stop trace failed: %s", resp.Status())
	}

	return nil
}

func (r *EupfHttpRepository) GetUpfConfig(ctx context.Context, baseURL string) (*domain.UpfConfig, error) {
	client := r.getClient(baseURL)

	resp, err := client.R().
		SetContext(ctx).
		SetResult(domain.UpfConfig{}).
		Get("/config/")

	if err != nil {
		return nil, err
	}

	if resp.IsError() {
		return nil, fmt.Errorf("get upf config failed: %s", resp.Status())
	}

	return resp.Result().(*domain.UpfConfig), nil
}

func (r *EupfHttpRepository) sendRestoreRequest(ctx context.Context, baseURL, path string, body any) error {
	client := r.getClient(baseURL)

	req := client.R().
		SetContext(ctx).
		SetBody(body)

	resp, err := req.Post(path)
	if err != nil {
		return err
	}

	if resp.IsError() {
		return fmt.Errorf("request to %s failed: %s", path, resp.String())
	}

	return nil
}

// configList sends an explicit empty list when no entries are configured.
func configList(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func (r *EupfHttpRepository) RestoreConfigLoggingLevel(ctx context.Context, logLevel string, baseURL string) error {
	body := models.LoggingLevelConfig{
		LoggingLevel: logLevel,
	}

	return r.sendRestoreRequest(ctx, baseURL, "/config/logging_level", body)
}

func (r *EupfHttpRepository) RestoreConfigLoggingCaller(ctx context.Context, logCaller bool, baseURL string) error {
	body := models.LoggingCallerConfig{
		LoggingCaller: logCaller,
	}

	return r.sendRestoreRequest(ctx, baseURL, "/config/logging_caller", body)

}

func (r *EupfHttpRepository) RestoreConfigDataPlaneEbpf(ctx context.Context, interfaceName []string, xdpAttachMode string, baseURL string) error {
	body := models.DataPlaneEbpfConfig{
		InterfaceName: configList(interfaceName),
		XDPAttachMode: xdpAttachMode,
	}

	return r.sendRestoreRequest(ctx, baseURL, "/config/dataplane_ebpf", body)

}

func (r *EupfHttpRepository) RestoreConfigDataPlaneAddresses(ctx context.Context, n3Address string, n9Address string, baseURL string) error {
	body := models.DataPlaneAddressesConfig{
		N3Address: n3Address,
		N9Address: n9Address,
	}

	return r.sendRestoreRequest(ctx, baseURL, "/config/dataplane_addresses", body)

}

func (r *EupfHttpRepository) RestoreConfigPFCPN4(ctx context.Context, pfcpAddress string, pfcpNodeId string, pfcpRemoteNode []string, baseURL string) error {
	body := models.PFCPN4Config{
		PFCPAddress:    pfcpAddress,
		PFCPNodeID:     pfcpNodeId,
		PFCPRemoteNode: configList(pfcpRemoteNode),
	}

	return r.sendRestoreRequest(ctx, baseURL, "/config/pfcp_n4", body)

}

func (r *EupfHttpRepository) RestoreConfigPFCPSxa(ctx context.Context, sxaAddress string, sxaNodeId string, sxaRemoteNode []string, baseURL string) error {
	body := models.PFCPSxaConfig{
		SXAAddress:    sxaAddress,
		SXANodeID:     sxaNodeId,
		SXARemoteNode: configList(sxaRemoteNode),
	}

	return r.sendRestoreRequest(ctx, baseURL, "/config/pfcp_sxa", body)

}

func (r *EupfHttpRepository) RestoreConfigPFCPSxb(ctx context.Context, sxbAddress string, sxbNodeId string, sxbRemoteNode []string, baseURL string) error {
	body := models.PFCPSxbConfig{
		SXBAddress:    sxbAddress,
		SXBNodeID:     sxbNodeId,
		SXBRemoteNode: configList(sxbRemoteNode),
	}

	return r.sendRestoreRequest(ctx, baseURL, "/config/pfcp_sxb", body)

}

func (r *EupfHttpRepository) RestoreConfigPFCPTimers(ctx context.Context, associationSetupTimeout uint32, heartbeatTimeout uint32, baseURL string) error {
	body := models.PFCPTimersConfig{
		AssociationSetupTimeout: associationSetupTimeout,
		HeartbeatTimeout:        heartbeatTimeout,
	}

	return r.sendRestoreRequest(ctx, baseURL, "/config/pfcp_timers", body)
}

func (r *EupfHttpRepository) RestoreConfigGTPPath(ctx context.Context, gtpPeer []string, gtpEchoInterval uint32, baseURL string) error {
	body := models.GTPPathConfig{
		GtpPeer:         configList(gtpPeer),
		GtpEchoInterval: gtpEchoInterval,
	}

	if err := body.Validate(); err != nil {
		return err
	}
	return r.sendRestoreRequest(ctx, baseURL, "/config/gtp_path", body)
}

func (r *EupfHttpRepository) SessionShow(ctx context.Context, ip, teid, baseURL string) ([]domain.PfcpSession, error) {
	filters := make(map[string]string)
	if ip != "" {
		filters["ip"] = ip
	}
	if teid != "" {
		filters["teid"] = teid
	}
	return listPages[domain.PfcpSession](ctx, r.getClient(baseURL), "/pfcp_sessions", filters)
}

// Older servers return a single array without a continuation header.
func listPages[T any](ctx context.Context, client *resty.Client, path string, filters map[string]string) ([]T, error) {
	var all []T
	for {
		var rows []T
		req := client.R().SetContext(ctx).SetResult(&rows).ForceContentType("application/json").SetQueryParam("limit", "1000")
		for key, value := range filters {
			req.SetQueryParam(key, value)
		}
		if len(all) > 0 {
			req.SetQueryParam("offset", strconv.Itoa(len(all)))
		}
		resp, err := req.Get(path)
		if err != nil {
			return nil, err
		}
		if resp.IsError() {
			return nil, fmt.Errorf("get %s failed: %s", path, resp.Status())
		}
		all = append(all, rows...)
		next := resp.Header().Get("X-Next-Offset")
		if next == "" {
			return all, nil
		}
		if len(rows) == 0 || next != strconv.Itoa(len(all)) {
			return nil, fmt.Errorf("invalid continuation offset for %s", path)
		}
	}
}

func (r *EupfHttpRepository) SessionReleaseByIMSI(ctx context.Context, imsi, baseURL string) error {
	client := r.getClient(baseURL)
	req := client.R().SetContext(ctx).SetQueryParam("imsi", imsi)

	resp, err := req.Delete("/pfcp_sessions")
	if err != nil {
		return err
	}

	if resp.IsError() {
		return fmt.Errorf("delete pfcp sessions by imsi failed: %s", resp.Status())
	}

	return nil
}

func (r *EupfHttpRepository) SessionReleaseByMSISDN(ctx context.Context, msisdn, baseURL string) error {
	client := r.getClient(baseURL)
	req := client.R().SetContext(ctx).SetQueryParam("msisdn", msisdn)

	resp, err := req.Delete("/pfcp_sessions")
	if err != nil {
		return err
	}

	if resp.IsError() {
		return fmt.Errorf("delete pfcp sessions by msisdn failed: %s", resp.Status())
	}

	return nil
}

func (r *EupfHttpRepository) SessionReleaseByID(ctx context.Context, id, baseURL string) error {
	client := r.getClient(baseURL)
	req := client.R().SetContext(ctx).SetQueryParam("id", id)

	resp, err := req.Delete("/pfcp_sessions")
	if err != nil {
		return err
	}

	if resp.IsError() {
		return fmt.Errorf("delete pfcp sessions by session id failed: %s", resp.Status())
	}

	return nil
}
