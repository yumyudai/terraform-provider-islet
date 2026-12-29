package client

import "time"

// ErrorResponse matches the OpenAPI ErrorResponse schema.
type ErrorResponse struct {
	Code        string   `json:"code"`
	Message     string   `json:"message"`
	Suggestions []string `json:"suggestions,omitempty"`
}

// DeletedResponse matches the OpenAPI DeletedResponse schema.
type DeletedResponse struct {
	Deleted bool `json:"deleted"`
}

// VPC matches the OpenAPI VPC schema.
type VPC struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	IsDefault bool      `json:"is_default"`
	CIDR      string    `json:"cidr"`
	IPv6CIDR  string    `json:"ipv6_cidr,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// VPCListResponse matches the OpenAPI VPCListResponse schema.
type VPCListResponse struct {
	VPCs []VPC `json:"vpcs"`
}

// VPCSandbox matches the OpenAPI VPCSandbox schema.
type VPCSandbox struct {
	ID         string   `json:"id"`
	Slug       string   `json:"slug"`
	Status     string   `json:"status"`
	Mode       string   `json:"mode"`
	InternalIP string   `json:"internal_ip"`
	Tags       []string `json:"tags"`
}

// VPCDetail matches the OpenAPI VPCDetail schema.
type VPCDetail struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	IsDefault     bool           `json:"is_default"`
	CIDR          string         `json:"cidr"`
	IPv6CIDR      string         `json:"ipv6_cidr,omitempty"`
	FirewallRules []FirewallRule `json:"firewall_rules"`
	Routes        []VPCRoute     `json:"routes"`
	Sandboxes     []VPCSandbox   `json:"sandboxes"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
}

// CreateVPCRequest matches the OpenAPI CreateVPCRequest schema.
type CreateVPCRequest struct {
	Name          string              `json:"name"`
	FirewallRules []FirewallRuleInput `json:"firewall_rules,omitempty"`
	Routes        []VPCRouteInput     `json:"routes,omitempty"`
}

// PortRange matches the OpenAPI PortRange schema.
type PortRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// FirewallEndpointInput matches the OpenAPI FirewallEndpointInput schema.
type FirewallEndpointInput struct {
	Self    bool   `json:"self,omitempty"`
	Tag     string `json:"tag,omitempty"`
	Sandbox string `json:"sandbox,omitempty"`
	CIDR    string `json:"cidr,omitempty"`
	Public  bool   `json:"public,omitempty"`
}

// FirewallEndpoint matches the OpenAPI FirewallEndpoint schema.
type FirewallEndpoint struct {
	Self        bool   `json:"self,omitempty"`
	Tag         string `json:"tag,omitempty"`
	SandboxID   string `json:"sandbox_id,omitempty"`
	SandboxSlug string `json:"sandbox_slug,omitempty"`
	CIDR        string `json:"cidr,omitempty"`
	Public      bool   `json:"public,omitempty"`
}

// FirewallRuleInput matches the OpenAPI FirewallRuleInput schema.
type FirewallRuleInput struct {
	Name        string                `json:"name,omitempty"`
	Priority    int                   `json:"priority"`
	Action      string                `json:"action"`
	Source      FirewallEndpointInput `json:"source"`
	Destination FirewallEndpointInput `json:"destination"`
	Protocol    string                `json:"protocol,omitempty"`
	Ports       []string              `json:"ports,omitempty"`
}

// FirewallRule matches the OpenAPI FirewallRule schema.
type FirewallRule struct {
	ID          string           `json:"id"`
	VPCID       string           `json:"vpc_id"`
	VPCName     string           `json:"vpc_name,omitempty"`
	Name        string           `json:"name"`
	Priority    int              `json:"priority"`
	Action      string           `json:"action"`
	Source      FirewallEndpoint `json:"source"`
	Destination FirewallEndpoint `json:"destination"`
	Protocol    string           `json:"protocol"`
	Ports       []PortRange      `json:"ports"`
	CreatedAt   time.Time        `json:"created_at"`
	UpdatedAt   time.Time        `json:"updated_at"`
}

// FirewallRuleListResponse matches the OpenAPI FirewallRuleListResponse schema.
type FirewallRuleListResponse struct {
	FirewallRules []FirewallRule `json:"firewall_rules"`
}

// VPCRouteInput matches the OpenAPI VPCRouteInput schema.
type VPCRouteInput struct {
	Name            string   `json:"name,omitempty"`
	DestinationCIDR string   `json:"destination_cidr"`
	NextHopSandbox  string   `json:"next_hop_sandbox"`
	SourceTags      []string `json:"source_tags,omitempty"`
}

// VPCRoute matches the OpenAPI VPCRoute schema.
type VPCRoute struct {
	ID                 string    `json:"id"`
	VPCID              string    `json:"vpc_id"`
	Name               string    `json:"name"`
	DestinationCIDR    string    `json:"destination_cidr"`
	NextHopSandboxID   string    `json:"next_hop_sandbox_id"`
	NextHopSandboxSlug string    `json:"next_hop_sandbox_slug,omitempty"`
	NextHopStatus      string    `json:"next_hop_status,omitempty"`
	SourceTags         []string  `json:"source_tags"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// VPCRouteListResponse matches the OpenAPI VPCRouteListResponse schema.
type VPCRouteListResponse struct {
	Routes []VPCRoute `json:"routes"`
}

// WorkspaceMountRequest matches the OpenAPI WorkspaceMountRequest schema.
type WorkspaceMountRequest struct {
	WorkspaceID string `json:"workspace_id"`
	MountPath   string `json:"mount_path,omitempty"`
	AccessMode  string `json:"access_mode,omitempty"`
}

// WorkspaceAttachment matches the OpenAPI WorkspaceAttachment schema.
type WorkspaceAttachment struct {
	WorkspaceID string `json:"workspace_id"`
	Name        string `json:"name"`
	MountPath   string `json:"mount_path"`
	AccessMode  string `json:"access_mode"`
}

// WorkspaceUsage matches the OpenAPI WorkspaceUsage schema.
type WorkspaceUsage struct {
	UsedBytes   int64 `json:"used_bytes"`
	UsedInodes  int64 `json:"used_inodes"`
	LimitBytes  int64 `json:"limit_bytes"`
	LimitInodes int64 `json:"limit_inodes"`
}

// Workspace matches the OpenAPI Workspace schema.
type Workspace struct {
	ID                 string          `json:"id"`
	Name               string          `json:"name"`
	CapacityLimitBytes int64           `json:"capacity_limit_bytes"`
	Usage              *WorkspaceUsage `json:"usage,omitempty"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

// WorkspaceListResponse matches the OpenAPI WorkspaceListResponse schema.
type WorkspaceListResponse struct {
	Workspaces []Workspace `json:"workspaces"`
}

// CreateWorkspaceRequest matches the OpenAPI CreateWorkspaceRequest schema.
type CreateWorkspaceRequest struct {
	Name string `json:"name"`
}

// FileEntry matches the OpenAPI FileEntry schema.
type FileEntry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	Type    string    `json:"type"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	ModTime time.Time `json:"mod_time"`
}

// FileListResponse matches the OpenAPI FileListResponse schema.
type FileListResponse struct {
	Entries    []FileEntry `json:"entries"`
	NextCursor string      `json:"next_cursor,omitempty"`
}

// PortExposure matches the OpenAPI PortExposure schema.
type PortExposure struct {
	ID        string    `json:"id"`
	SandboxID string    `json:"sandbox_id"`
	Port      int       `json:"port"`
	IsPrimary bool      `json:"is_primary"`
	URL       string    `json:"url"`
	CreatedAt time.Time `json:"created_at"`
}

// ExposePortRequest matches the OpenAPI ExposePortRequest schema.
type ExposePortRequest struct {
	Port      int  `json:"port"`
	IsPrimary bool `json:"is_primary,omitempty"`
}

// CreateSandboxRequest matches the OpenAPI CreateSandboxRequest schema.
type CreateSandboxRequest struct {
	Slug                 string                  `json:"slug,omitempty"`
	VPC                  string                  `json:"vpc,omitempty"`
	Tags                 []string                `json:"tags,omitempty"`
	OCIImage             string                  `json:"oci_image"`
	Cmd                  []string                `json:"cmd,omitempty"`
	Entrypoint           []string                `json:"entrypoint,omitempty"`
	Workdir              string                  `json:"workdir,omitempty"`
	Env                  map[string]string       `json:"env,omitempty"`
	Mode                 string                  `json:"mode,omitempty"`
	AlwaysOn             bool                    `json:"always_on,omitempty"`
	TTLSeconds           int                     `json:"ttl_seconds,omitempty"`
	WarmIdleTimeoutSec   int                     `json:"warm_idle_timeout_sec,omitempty"`
	VCPU                 int                     `json:"vcpu"`
	RAMMB                int                     `json:"ram_mb"`
	DiskMB               int                     `json:"disk_mb"`
	BandwidthUpMbps      int                     `json:"bandwidth_up_mbps,omitempty"`
	BandwidthDownMbps    int                     `json:"bandwidth_down_mbps,omitempty"`
	NestedContainers     bool                    `json:"nested_containers,omitempty"`
	ContainerScratchMB   int                     `json:"container_scratch_mb,omitempty"`
	Workspaces           []WorkspaceMountRequest `json:"workspaces,omitempty"`
	SecretIDs            []string                `json:"secret_ids,omitempty"`
	RegistryCredentialID string                  `json:"registry_credential_id,omitempty"`
}

// Sandbox matches the OpenAPI Sandbox schema.
type Sandbox struct {
	ID                    string                `json:"id"`
	UserID                string                `json:"user_id"`
	VPCID                 string                `json:"vpc_id"`
	VPCName               string                `json:"vpc_name,omitempty"`
	Tags                  []string              `json:"tags"`
	Slug                  string                `json:"slug"`
	IsCustomSlug          bool                  `json:"is_custom_slug"`
	ParentSandboxID       string                `json:"parent_sandbox_id,omitempty"`
	Mode                  string                `json:"mode"`
	AlwaysOn              bool                  `json:"always_on"`
	Status                string                `json:"status"`
	StateVersion          int64                 `json:"state_version"`
	BootEpoch             int64                 `json:"boot_epoch"`
	FailureReason         string                `json:"failure_reason,omitempty"`
	FailureMessage        string                `json:"failure_message,omitempty"`
	ExitCode              *int32                `json:"exit_code,omitempty"`
	OCIImage              string                `json:"oci_image"`
	OCIDigest             string                `json:"oci_digest,omitempty"`
	Cmd                   []string              `json:"cmd,omitempty"`
	Entrypoint            []string              `json:"entrypoint,omitempty"`
	Workdir               string                `json:"workdir,omitempty"`
	Env                   map[string]string     `json:"env,omitempty"`
	VCPU                  int                   `json:"vcpu"`
	RAMMB                 int                   `json:"ram_mb"`
	DiskMB                int                   `json:"disk_mb"`
	BandwidthUpMbps       int                   `json:"bandwidth_up_mbps"`
	BandwidthDownMbps     int                   `json:"bandwidth_down_mbps"`
	MemoryShared          bool                  `json:"memory_shared"`
	IsCowBranch           bool                  `json:"is_cow_branch"`
	NestedContainers      bool                  `json:"nested_containers"`
	ContainerScratchMB    int                   `json:"container_scratch_mb"`
	WarmIdleTimeoutSec    int                   `json:"warm_idle_timeout_sec"`
	LastInboundActivityAt time.Time             `json:"last_inbound_activity_at"`
	SuspendedAt           *time.Time            `json:"suspended_at,omitempty"`
	TTLExpiresAt          *time.Time            `json:"ttl_expires_at,omitempty"`
	GraceExpiresAt        *time.Time            `json:"grace_expires_at,omitempty"`
	InternalIP            string                `json:"internal_ip"`
	InternalIPv6          string                `json:"internal_ipv6,omitempty"`
	Workspaces            []WorkspaceAttachment `json:"workspaces,omitempty"`
	PortExposures         []PortExposure        `json:"port_exposures,omitempty"`
	SecretIDs             []string              `json:"secret_ids,omitempty"`
	CreatedAt             time.Time             `json:"created_at"`
	UpdatedAt             time.Time             `json:"updated_at"`
}

// SandboxListResponse matches the OpenAPI SandboxListResponse schema.
type SandboxListResponse struct {
	Sandboxes []Sandbox `json:"sandboxes"`
}

// UpdateSandboxTagsRequest matches the OpenAPI UpdateSandboxTagsRequest schema.
type UpdateSandboxTagsRequest struct {
	Tags []string `json:"tags"`
}

// ExecRequest matches the OpenAPI ExecRequest schema.
type ExecRequest struct {
	Cmd       []string          `json:"cmd"`
	Env       map[string]string `json:"env,omitempty"`
	Workdir   string            `json:"workdir,omitempty"`
	Stdin     string            `json:"stdin,omitempty"`
	TimeoutMS int64             `json:"timeout_ms,omitempty"`
}

// ExecResponse matches the OpenAPI ExecResponse schema.
type ExecResponse struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

// Secret matches the OpenAPI Secret schema.
type Secret struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	SecretVersion int32     `json:"secret_version"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// SecretListResponse matches the OpenAPI SecretListResponse schema.
type SecretListResponse struct {
	Secrets []Secret `json:"secrets"`
}

// CreateSecretRequest matches the OpenAPI CreateSecretRequest schema.
type CreateSecretRequest struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// UpdateSecretRequest matches the OpenAPI UpdateSecretRequest schema.
type UpdateSecretRequest struct {
	Value string `json:"value"`
}
