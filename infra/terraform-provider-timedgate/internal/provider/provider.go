package provider

import (
	"context"
	"os"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ provider.Provider = &TimedGateProvider{}

type TimedGateProvider struct {
	version string
}

type TimedGateProviderModel struct {
	APIURL types.String `tfsdk:"api_url"`
	APIKey types.String `tfsdk:"api_key"`
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &TimedGateProvider{version: version}
	}
}

func (p *TimedGateProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "timedgate"
	resp.Version = p.version
}

func (p *TimedGateProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Declaratively manage TimedGate Zero-Custody PAM Connector Pools, SSH/RDP/PostgreSQL Targets, Vendor Groups, and Quorum Access Policies.",
		Attributes: map[string]schema.Attribute{
			"api_url": schema.StringAttribute{
				Optional:    true,
				Description: "TimedGate Control Plane URL (must be https:// unless strictly loopback; defaults to TG_API_URL or https://api.timedgate.com).",
			},
			"api_key": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Scoped Service Account API Key (`tg_live_*`, defaults to TG_API_KEY env var).",
			},
		},
	}
}

func (p *TimedGateProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var config TimedGateProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	apiURL := os.Getenv("TG_API_URL")
	if !config.APIURL.IsNull() && !config.APIURL.IsUnknown() {
		apiURL = config.APIURL.ValueString()
	}
	if strings.TrimSpace(apiURL) == "" {
		apiURL = defaultAPIURL
	}

	apiKey := os.Getenv("TG_API_KEY")
	if !config.APIKey.IsNull() && !config.APIKey.IsUnknown() {
		apiKey = config.APIKey.ValueString()
	}
	if strings.TrimSpace(apiKey) == "" {
		resp.Diagnostics.AddError(
			"Missing TimedGate API Key",
			"Set `api_key` in the provider configuration or export `TG_API_KEY=tg_live_...`.",
		)
		return
	}

	cli, err := NewAPIClient(apiURL, apiKey)
	if err != nil {
		resp.Diagnostics.AddError(
			"Invalid TimedGate API URL",
			err.Error(),
		)
		return
	}
	resp.DataSourceData = cli
	resp.ResourceData = cli
}

func (p *TimedGateProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewConnectorPoolResource,
		NewTargetResource,
		NewVendorGroupResource,
		NewAccessPolicyResource,
	}
}

func (p *TimedGateProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return nil
}
