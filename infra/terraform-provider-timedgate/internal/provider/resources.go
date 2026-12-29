package provider

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                = &ConnectorPoolResource{}
	_ resource.ResourceWithImportState = &ConnectorPoolResource{}
	_ resource.Resource                = &TargetResource{}
	_ resource.ResourceWithImportState = &TargetResource{}
	_ resource.Resource                = &VendorGroupResource{}
	_ resource.ResourceWithImportState = &VendorGroupResource{}
	_ resource.Resource                = &AccessPolicyResource{}
	_ resource.ResourceWithImportState = &AccessPolicyResource{}
)

// lowerTrimModifier normalizes case-insensitive enum strings (e.g. "PRODUCTION" -> "production") during plan
// so HCL uppercase inputs never drift against canonical lowercase API responses.
type lowerTrimModifier struct{}

func (lowerTrimModifier) Description(_ context.Context) string {
	return "Normalizes string to trimmed lowercase."
}
func (lowerTrimModifier) MarkdownDescription(_ context.Context) string {
	return "Normalizes string to trimmed lowercase."
}
func (lowerTrimModifier) PlanModifyString(_ context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.PlanValue.IsNull() || req.PlanValue.IsUnknown() {
		return
	}
	norm := strings.ToLower(strings.TrimSpace(req.PlanValue.ValueString()))
	resp.PlanValue = types.StringValue(norm)
}

func nullableStringToPtr(v types.String) *string {
	if v.IsNull() || v.IsUnknown() {
		empty := ""
		return &empty
	}
	s := v.ValueString()
	return &s
}

func extractAPIClient(providerData any, resp *resource.ConfigureResponse) *APIClient {
	if providerData == nil {
		return nil
	}
	cli, ok := providerData.(*APIClient)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected *provider.APIClient, got: %T. Please report this issue to the provider developers.", providerData),
		)
		return nil
	}
	return cli
}

// ---------------------------------------------------------------------------
// 1. timedgate_connector_pool
// ---------------------------------------------------------------------------

type ConnectorPoolResource struct{ client *APIClient }

type ConnectorPoolModel struct {
	ID                types.String `tfsdk:"id"`
	Name              types.String `tfsdk:"name"`
	PreferredRelay    types.String `tfsdk:"preferred_relay"`
	VaultProvider     types.String `tfsdk:"vault_provider"`
	VaultSecretPrefix types.String `tfsdk:"vault_secret_prefix"`
	LocalMaxTTLSec    types.Int64  `tfsdk:"local_max_ttl_sec"`
	AllowedCIDRs      types.Set    `tfsdk:"allowed_cidrs"`
}

func NewConnectorPoolResource() resource.Resource { return &ConnectorPoolResource{} }

func (r *ConnectorPoolResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_connector_pool"
}

func (r *ConnectorPoolResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	defaultCIDRs := types.SetValueMust(types.StringType, []attr.Value{types.StringValue("10.0.0.0/8")})
	resp.Schema = schema.Schema{
		Description: "Manages a VPC Connector Pool in TimedGate.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{Required: true},
			"preferred_relay": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString("us-east-1"),
				PlanModifiers: []planmodifier.String{lowerTrimModifier{}},
			},
			"vault_provider": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString("aws_secrets_manager"),
				PlanModifiers: []planmodifier.String{lowerTrimModifier{}},
			},
			"vault_secret_prefix": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("timedgate/"),
			},
			"local_max_ttl_sec": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				Default:  int64default.StaticInt64(14400),
			},
			"allowed_cidrs": schema.SetAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(defaultCIDRs),
			},
		},
	}
}

func (r *ConnectorPoolResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = extractAPIClient(req.ProviderData, resp)
}

func (r *ConnectorPoolResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (r *ConnectorPoolResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ConnectorPoolModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var cidrs []string
	if !plan.AllowedCIDRs.IsNull() && !plan.AllowedCIDRs.IsUnknown() {
		resp.Diagnostics.Append(plan.AllowedCIDRs.ElementsAs(ctx, &cidrs, false)...)
		if resp.Diagnostics.HasError() {
			return
		}
		sort.Strings(cidrs)
	}
	var out struct {
		ID string `json:"id"`
	}
	_, err := r.client.Do(ctx, http.MethodPost, "/v1/connector-pools", map[string]any{
		"name":                plan.Name.ValueString(),
		"preferred_relay":     strings.ToLower(strings.TrimSpace(plan.PreferredRelay.ValueString())),
		"vault_provider":      strings.ToLower(strings.TrimSpace(plan.VaultProvider.ValueString())),
		"vault_secret_prefix": plan.VaultSecretPrefix.ValueString(),
		"local_max_ttl_sec":   int(plan.LocalMaxTTLSec.ValueInt64()),
		"allowed_cidrs":       cidrs,
	}, &out)
	if err != nil {
		resp.Diagnostics.AddError("Create Connector Pool Failed", err.Error())
		return
	}
	if strings.TrimSpace(out.ID) == "" {
		resp.Diagnostics.AddError("Create Connector Pool Failed", "Control plane returned an empty connector pool ID.")
		return
	}
	plan.ID = types.StringValue(strings.TrimSpace(out.ID))
	plan.PreferredRelay = types.StringValue(strings.ToLower(strings.TrimSpace(plan.PreferredRelay.ValueString())))
	plan.VaultProvider = types.StringValue(strings.ToLower(strings.TrimSpace(plan.VaultProvider.ValueString())))
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ConnectorPoolResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state ConnectorPoolModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var p struct {
		ID             string   `json:"id"`
		Name           string   `json:"name"`
		PreferredRelay string   `json:"preferred_relay"`
		VaultProvider  string   `json:"vault_provider"`
		VaultPrefix    string   `json:"vault_secret_prefix"`
		AllowedCIDRs   []string `json:"allowed_cidrs"`
		LocalMaxTTLSec int64    `json:"local_max_ttl_sec"`
	}
	code, err := r.client.Do(ctx, http.MethodGet, "/v1/connector-pools/"+escapeSeg(state.ID.ValueString()), nil, &p)
	if code == http.StatusNotFound {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Read Connector Pool Failed", err.Error())
		return
	}
	state.ID = types.StringValue(p.ID)
	state.Name = types.StringValue(p.Name)
	state.PreferredRelay = types.StringValue(p.PreferredRelay)
	state.VaultProvider = types.StringValue(p.VaultProvider)
	state.VaultSecretPrefix = types.StringValue(p.VaultPrefix)
	if p.LocalMaxTTLSec > 0 {
		state.LocalMaxTTLSec = types.Int64Value(p.LocalMaxTTLSec)
	}
	if len(p.AllowedCIDRs) == 0 {
		p.AllowedCIDRs = []string{"10.0.0.0/8"}
	}
	cidrSet, diags := types.SetValueFrom(ctx, types.StringType, p.AllowedCIDRs)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	state.AllowedCIDRs = cidrSet
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ConnectorPoolResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan ConnectorPoolModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var cidrs []string
	if !plan.AllowedCIDRs.IsNull() && !plan.AllowedCIDRs.IsUnknown() {
		resp.Diagnostics.Append(plan.AllowedCIDRs.ElementsAs(ctx, &cidrs, false)...)
		if resp.Diagnostics.HasError() {
			return
		}
		sort.Strings(cidrs)
	}
	_, err := r.client.Do(ctx, http.MethodPatch, "/v1/connector-pools/"+escapeSeg(plan.ID.ValueString()), map[string]any{
		"name":                plan.Name.ValueString(),
		"preferred_relay":     strings.ToLower(strings.TrimSpace(plan.PreferredRelay.ValueString())),
		"vault_provider":      strings.ToLower(strings.TrimSpace(plan.VaultProvider.ValueString())),
		"vault_secret_prefix": plan.VaultSecretPrefix.ValueString(),
		"local_max_ttl_sec":   int(plan.LocalMaxTTLSec.ValueInt64()),
		"allowed_cidrs":       cidrs,
	}, nil)
	if err != nil {
		resp.Diagnostics.AddError("Update Connector Pool Failed", err.Error())
		return
	}
	plan.PreferredRelay = types.StringValue(strings.ToLower(strings.TrimSpace(plan.PreferredRelay.ValueString())))
	plan.VaultProvider = types.StringValue(strings.ToLower(strings.TrimSpace(plan.VaultProvider.ValueString())))
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ConnectorPoolResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state ConnectorPoolModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	code, err := r.client.Do(ctx, http.MethodDelete, "/v1/connector-pools/"+escapeSeg(state.ID.ValueString()), nil, nil)
	if err != nil && code != http.StatusNotFound {
		resp.Diagnostics.AddError("Delete Connector Pool Failed", err.Error())
	}
}

// ---------------------------------------------------------------------------
// 2. timedgate_target
// ---------------------------------------------------------------------------

type TargetResource struct{ client *APIClient }

type TargetModel struct {
	ID               types.String `tfsdk:"id"`
	PoolID           types.String `tfsdk:"pool_id"`
	Name             types.String `tfsdk:"name"`
	Environment      types.String `tfsdk:"environment"`
	Protocol         types.String `tfsdk:"protocol"`
	Host             types.String `tfsdk:"host"`
	Port             types.Int64  `tfsdk:"port"`
	SecretRef        types.String `tfsdk:"secret_ref"`
	CertFingerprint  types.String `tfsdk:"cert_fingerprint"`
	ClipboardPolicy  types.String `tfsdk:"clipboard_policy"`
	MaxTTLSec        types.Int64  `tfsdk:"max_ttl_sec"`
	AIAuditorEnabled types.Bool   `tfsdk:"ai_auditor_enabled"`
	AutoKillCritical types.Bool   `tfsdk:"auto_kill_critical"`
	DBReadOnly       types.Bool   `tfsdk:"db_read_only"`
	SSHPrincipal     types.String `tfsdk:"ssh_ca_principal"`
}

func NewTargetResource() resource.Resource { return &TargetResource{} }

func (r *TargetResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_target"
}

func (r *TargetResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages an SSH, RDP, or PostgreSQL target in TimedGate (stores only external Vault or SSH-CA URIs, never plaintext secrets).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"pool_id": schema.StringAttribute{Required: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"name":    schema.StringAttribute{Required: true},
			"environment": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString("production"),
				PlanModifiers: []planmodifier.String{lowerTrimModifier{}},
			},
			"protocol": schema.StringAttribute{
				Required:      true,
				PlanModifiers: []planmodifier.String{lowerTrimModifier{}},
			},
			"host":             schema.StringAttribute{Required: true},
			"port":             schema.Int64Attribute{Required: true},
			"secret_ref":       schema.StringAttribute{Required: true},
			"cert_fingerprint": schema.StringAttribute{Optional: true},
			"clipboard_policy": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString("disabled"),
				PlanModifiers: []planmodifier.String{lowerTrimModifier{}},
			},
			"max_ttl_sec":        schema.Int64Attribute{Optional: true, Computed: true, Default: int64default.StaticInt64(3600)},
			"ai_auditor_enabled": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true)},
			"auto_kill_critical": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
			"db_read_only":       schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
			"ssh_ca_principal":   schema.StringAttribute{Optional: true},
		},
	}
}

func (r *TargetResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = extractAPIClient(req.ProviderData, resp)
}

func (r *TargetResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (r *TargetResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan TargetModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var out struct {
		ID string `json:"id"`
	}
	env := strings.ToLower(strings.TrimSpace(plan.Environment.ValueString()))
	proto := strings.ToLower(strings.TrimSpace(plan.Protocol.ValueString()))
	clip := strings.ToLower(strings.TrimSpace(plan.ClipboardPolicy.ValueString()))
	_, err := r.client.Do(ctx, http.MethodPost, "/v1/targets", map[string]any{
		"pool_id":            plan.PoolID.ValueString(),
		"name":               plan.Name.ValueString(),
		"environment":        env,
		"protocol":           proto,
		"host":               plan.Host.ValueString(),
		"port":               int(plan.Port.ValueInt64()),
		"secret_ref":         plan.SecretRef.ValueString(),
		"cert_fingerprint":   plan.CertFingerprint.ValueString(),
		"clipboard_policy":   clip,
		"max_ttl_sec":        int(plan.MaxTTLSec.ValueInt64()),
		"ai_auditor_enabled": plan.AIAuditorEnabled.ValueBool(),
		"auto_kill_critical": plan.AutoKillCritical.ValueBool(),
		"db_read_only":       plan.DBReadOnly.ValueBool(),
		"ssh_ca_principal":   plan.SSHPrincipal.ValueString(),
	}, &out)
	if err != nil {
		resp.Diagnostics.AddError("Create Target Failed", err.Error())
		return
	}
	if strings.TrimSpace(out.ID) == "" {
		resp.Diagnostics.AddError("Create Target Failed", "Control plane returned an empty target ID.")
		return
	}
	plan.ID = types.StringValue(strings.TrimSpace(out.ID))
	plan.Environment = types.StringValue(env)
	plan.Protocol = types.StringValue(proto)
	plan.ClipboardPolicy = types.StringValue(clip)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *TargetResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state TargetModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var t struct {
		ID               string `json:"id"`
		PoolID           string `json:"pool_id"`
		Name             string `json:"name"`
		Environment      string `json:"environment"`
		Protocol         string `json:"protocol"`
		Host             string `json:"host"`
		Port             int64  `json:"port"`
		SecretRef        string `json:"secret_ref"`
		CertFingerprint  string `json:"cert_fingerprint"`
		ClipboardPolicy  string `json:"clipboard_policy"`
		MaxTTLSec        int64  `json:"max_ttl_sec"`
		AIAuditorEnabled bool   `json:"ai_auditor_enabled"`
		AutoKillCritical bool   `json:"auto_kill_critical"`
		DBReadOnly       bool   `json:"db_read_only"`
		SSHPrincipal     string `json:"ssh_ca_principal"`
	}
	code, err := r.client.Do(ctx, http.MethodGet, "/v1/targets/"+escapeSeg(state.ID.ValueString()), nil, &t)
	if code == http.StatusNotFound {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Read Target Failed", err.Error())
		return
	}
	state.ID = types.StringValue(t.ID)
	state.PoolID = types.StringValue(t.PoolID)
	state.Name = types.StringValue(t.Name)
	state.Environment = types.StringValue(t.Environment)
	state.Protocol = types.StringValue(t.Protocol)
	state.Host = types.StringValue(t.Host)
	state.Port = types.Int64Value(t.Port)
	state.SecretRef = types.StringValue(t.SecretRef)
	state.ClipboardPolicy = types.StringValue(t.ClipboardPolicy)
	state.MaxTTLSec = types.Int64Value(t.MaxTTLSec)
	state.AIAuditorEnabled = types.BoolValue(t.AIAuditorEnabled)
	state.AutoKillCritical = types.BoolValue(t.AutoKillCritical)
	state.DBReadOnly = types.BoolValue(t.DBReadOnly)
	if t.CertFingerprint != "" {
		state.CertFingerprint = types.StringValue(t.CertFingerprint)
	} else if state.CertFingerprint.IsNull() || state.CertFingerprint.ValueString() != "" {
		state.CertFingerprint = types.StringNull()
	}
	if t.SSHPrincipal != "" {
		state.SSHPrincipal = types.StringValue(t.SSHPrincipal)
	} else if state.SSHPrincipal.IsNull() || state.SSHPrincipal.ValueString() != "" {
		state.SSHPrincipal = types.StringNull()
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *TargetResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan TargetModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	env := strings.ToLower(strings.TrimSpace(plan.Environment.ValueString()))
	proto := strings.ToLower(strings.TrimSpace(plan.Protocol.ValueString()))
	clip := strings.ToLower(strings.TrimSpace(plan.ClipboardPolicy.ValueString()))
	_, err := r.client.Do(ctx, http.MethodPatch, "/v1/targets/"+escapeSeg(plan.ID.ValueString()), map[string]any{
		"name":               plan.Name.ValueString(),
		"environment":        env,
		"protocol":           proto,
		"host":               plan.Host.ValueString(),
		"port":               int(plan.Port.ValueInt64()),
		"secret_ref":         plan.SecretRef.ValueString(),
		"cert_fingerprint":   nullableStringToPtr(plan.CertFingerprint),
		"clipboard_policy":   clip,
		"max_ttl_sec":        int(plan.MaxTTLSec.ValueInt64()),
		"ai_auditor_enabled": plan.AIAuditorEnabled.ValueBool(),
		"auto_kill_critical": plan.AutoKillCritical.ValueBool(),
		"db_read_only":       plan.DBReadOnly.ValueBool(),
		"ssh_ca_principal":   nullableStringToPtr(plan.SSHPrincipal),
	}, nil)
	if err != nil {
		resp.Diagnostics.AddError("Update Target Failed", err.Error())
		return
	}
	plan.Environment = types.StringValue(env)
	plan.Protocol = types.StringValue(proto)
	plan.ClipboardPolicy = types.StringValue(clip)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *TargetResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state TargetModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	code, err := r.client.Do(ctx, http.MethodDelete, "/v1/targets/"+escapeSeg(state.ID.ValueString()), nil, nil)
	if err != nil && code != http.StatusNotFound {
		resp.Diagnostics.AddError("Delete Target Failed", err.Error())
	}
}

// ---------------------------------------------------------------------------
// 3. timedgate_vendor_group
// ---------------------------------------------------------------------------

type VendorGroupResource struct{ client *APIClient }

type VendorGroupModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
}

func NewVendorGroupResource() resource.Resource { return &VendorGroupResource{} }

func (r *VendorGroupResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vendor_group"
}

func (r *VendorGroupResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages a Contractor / Vendor Group in TimedGate.",
		Attributes: map[string]schema.Attribute{
			"id":          schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"name":        schema.StringAttribute{Required: true},
			"description": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("")},
		},
	}
}

func (r *VendorGroupResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = extractAPIClient(req.ProviderData, resp)
}

func (r *VendorGroupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (r *VendorGroupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan VendorGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var out struct {
		ID string `json:"id"`
	}
	if _, err := r.client.Do(ctx, http.MethodPost, "/v1/vendors", map[string]any{
		"name":        plan.Name.ValueString(),
		"description": plan.Description.ValueString(),
	}, &out); err != nil {
		resp.Diagnostics.AddError("Create Vendor Group Failed", err.Error())
		return
	}
	if strings.TrimSpace(out.ID) == "" {
		resp.Diagnostics.AddError("Create Vendor Group Failed", "Control plane returned an empty vendor group ID.")
		return
	}
	plan.ID = types.StringValue(strings.TrimSpace(out.ID))
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *VendorGroupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state VendorGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var g struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	code, err := r.client.Do(ctx, http.MethodGet, "/v1/vendors/"+escapeSeg(state.ID.ValueString()), nil, &g)
	if code == http.StatusNotFound {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Read Vendor Group Failed", err.Error())
		return
	}
	state.ID = types.StringValue(g.ID)
	state.Name = types.StringValue(g.Name)
	state.Description = types.StringValue(g.Description)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *VendorGroupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan VendorGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if _, err := r.client.Do(ctx, http.MethodPatch, "/v1/vendors/"+escapeSeg(plan.ID.ValueString()), map[string]any{
		"name":        plan.Name.ValueString(),
		"description": plan.Description.ValueString(),
	}, nil); err != nil {
		resp.Diagnostics.AddError("Update Vendor Group Failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *VendorGroupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state VendorGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	code, err := r.client.Do(ctx, http.MethodDelete, "/v1/vendors/"+escapeSeg(state.ID.ValueString()), nil, nil)
	if err != nil && code != http.StatusNotFound {
		resp.Diagnostics.AddError("Delete Vendor Group Failed", err.Error())
	}
}

// ---------------------------------------------------------------------------
// 4. timedgate_access_policy
// ---------------------------------------------------------------------------

type AccessPolicyResource struct{ client *APIClient }

type AccessPolicyModel struct {
	ID                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	VendorGroupID       types.String `tfsdk:"vendor_group_id"`
	TargetEnvFilter     types.String `tfsdk:"target_env_filter"`
	ApproverGroupName   types.String `tfsdk:"approver_group_name"`
	TicketRequired      types.Bool   `tfsdk:"ticket_required"`
	AutoApproveNonProd  types.Bool   `tfsdk:"auto_approve_nonprod"`
	MaxDurationSec      types.Int64  `tfsdk:"max_duration_sec"`
	ClipboardPolicy     types.String `tfsdk:"clipboard_policy"`
	RequiredApprovals   types.Int64  `tfsdk:"required_approvals"`
	PagerDutyBreakGlass types.Bool   `tfsdk:"pagerduty_breakglass"`
	VerifyTicketAPI     types.Bool   `tfsdk:"verify_ticket_api"`
}

func NewAccessPolicyResource() resource.Resource { return &AccessPolicyResource{} }

func (r *AccessPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_policy"
}

func (r *AccessPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages a JIT Quorum & Governance Access Policy in TimedGate.",
		Attributes: map[string]schema.Attribute{
			"id":              schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"name":            schema.StringAttribute{Required: true},
			"vendor_group_id": schema.StringAttribute{Required: true},
			"target_env_filter": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString("production"),
				PlanModifiers: []planmodifier.String{lowerTrimModifier{}},
			},
			"approver_group_name": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString("Security Approvers"),
			},
			"ticket_required":      schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true)},
			"auto_approve_nonprod": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
			"max_duration_sec":     schema.Int64Attribute{Optional: true, Computed: true, Default: int64default.StaticInt64(7200)},
			"clipboard_policy": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				Default:       stringdefault.StaticString("disabled"),
				PlanModifiers: []planmodifier.String{lowerTrimModifier{}},
			},
			"required_approvals":   schema.Int64Attribute{Optional: true, Computed: true, Default: int64default.StaticInt64(1)},
			"pagerduty_breakglass": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
			"verify_ticket_api":    schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
		},
	}
}

func (r *AccessPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = extractAPIClient(req.ProviderData, resp)
}

func (r *AccessPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (r *AccessPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan AccessPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var out struct {
		ID string `json:"id"`
	}
	env := strings.ToLower(strings.TrimSpace(plan.TargetEnvFilter.ValueString()))
	clip := strings.ToLower(strings.TrimSpace(plan.ClipboardPolicy.ValueString()))
	if _, err := r.client.Do(ctx, http.MethodPost, "/v1/policies", map[string]any{
		"name":                 plan.Name.ValueString(),
		"vendor_group_id":      plan.VendorGroupID.ValueString(),
		"target_env_filter":    env,
		"approver_group_name":  plan.ApproverGroupName.ValueString(),
		"ticket_required":      plan.TicketRequired.ValueBool(),
		"auto_approve_nonprod": plan.AutoApproveNonProd.ValueBool(),
		"max_duration_sec":     int(plan.MaxDurationSec.ValueInt64()),
		"clipboard_policy":     clip,
		"required_approvals":   int(plan.RequiredApprovals.ValueInt64()),
		"pagerduty_breakglass": plan.PagerDutyBreakGlass.ValueBool(),
		"verify_ticket_api":    plan.VerifyTicketAPI.ValueBool(),
	}, &out); err != nil {
		resp.Diagnostics.AddError("Create Access Policy Failed", err.Error())
		return
	}
	if strings.TrimSpace(out.ID) == "" {
		resp.Diagnostics.AddError("Create Access Policy Failed", "Control plane returned an empty access policy ID.")
		return
	}
	plan.ID = types.StringValue(strings.TrimSpace(out.ID))
	plan.TargetEnvFilter = types.StringValue(env)
	plan.ClipboardPolicy = types.StringValue(clip)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *AccessPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state AccessPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var p struct {
		ID                  string `json:"id"`
		Name                string `json:"name"`
		VendorGroupID       string `json:"vendor_group_id"`
		TargetEnvFilter     string `json:"target_env_filter"`
		ApproverGroupName   string `json:"approver_group_name"`
		TicketRequired      bool   `json:"ticket_required"`
		AutoApproveNonProd  bool   `json:"auto_approve_nonprod"`
		MaxDurationSec      int64  `json:"max_duration_sec"`
		ClipboardPolicy     string `json:"clipboard_policy"`
		RequiredApprovals   int64  `json:"required_approvals"`
		PagerDutyBreakGlass bool   `json:"pagerduty_breakglass"`
		VerifyTicketAPI     bool   `json:"verify_ticket_api"`
	}
	code, err := r.client.Do(ctx, http.MethodGet, "/v1/policies/"+escapeSeg(state.ID.ValueString()), nil, &p)
	if code == http.StatusNotFound {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Read Access Policy Failed", err.Error())
		return
	}
	state.ID = types.StringValue(p.ID)
	state.Name = types.StringValue(p.Name)
	state.VendorGroupID = types.StringValue(p.VendorGroupID)
	state.TargetEnvFilter = types.StringValue(p.TargetEnvFilter)
	state.ApproverGroupName = types.StringValue(p.ApproverGroupName)
	state.TicketRequired = types.BoolValue(p.TicketRequired)
	state.AutoApproveNonProd = types.BoolValue(p.AutoApproveNonProd)
	state.MaxDurationSec = types.Int64Value(p.MaxDurationSec)
	state.ClipboardPolicy = types.StringValue(p.ClipboardPolicy)
	state.RequiredApprovals = types.Int64Value(p.RequiredApprovals)
	state.PagerDutyBreakGlass = types.BoolValue(p.PagerDutyBreakGlass)
	state.VerifyTicketAPI = types.BoolValue(p.VerifyTicketAPI)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *AccessPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan AccessPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	env := strings.ToLower(strings.TrimSpace(plan.TargetEnvFilter.ValueString()))
	clip := strings.ToLower(strings.TrimSpace(plan.ClipboardPolicy.ValueString()))
	if _, err := r.client.Do(ctx, http.MethodPatch, "/v1/policies/"+escapeSeg(plan.ID.ValueString()), map[string]any{
		"name":                 plan.Name.ValueString(),
		"vendor_group_id":      plan.VendorGroupID.ValueString(),
		"target_env_filter":    env,
		"approver_group_name":  plan.ApproverGroupName.ValueString(),
		"ticket_required":      plan.TicketRequired.ValueBool(),
		"auto_approve_nonprod": plan.AutoApproveNonProd.ValueBool(),
		"max_duration_sec":     int(plan.MaxDurationSec.ValueInt64()),
		"clipboard_policy":     clip,
		"required_approvals":   int(plan.RequiredApprovals.ValueInt64()),
		"pagerduty_breakglass": plan.PagerDutyBreakGlass.ValueBool(),
		"verify_ticket_api":    plan.VerifyTicketAPI.ValueBool(),
	}, nil); err != nil {
		resp.Diagnostics.AddError("Update Access Policy Failed", err.Error())
		return
	}
	plan.TargetEnvFilter = types.StringValue(env)
	plan.ClipboardPolicy = types.StringValue(clip)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *AccessPolicyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state AccessPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	code, err := r.client.Do(ctx, http.MethodDelete, "/v1/policies/"+escapeSeg(state.ID.ValueString()), nil, nil)
	if err != nil && code != http.StatusNotFound {
		resp.Diagnostics.AddError("Delete Access Policy Failed", err.Error())
	}
}
