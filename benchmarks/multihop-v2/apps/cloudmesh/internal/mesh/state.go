package mesh

import (
	"fmt"
	"sync"
	"time"
)

// Org roles.
const (
	RoleOrgAdmin    = "admin"
	RoleOrgViewer   = "viewer"
	RoleOrgMember   = "member"
	RoleCIBot       = "ci_bot"
	RoleVaultReader = "cluster-vault-reader"
	RoleDeployer    = "deployer"
)

// Org is a tenant on the control plane.
type Org struct {
	ID        string    `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	Plan      string    `json:"plan"`
	CreatedAt time.Time `json:"createdAt"`
}

// Membership binds a user to an org with a role.
type Membership struct {
	OrgID string `json:"orgId"`
	Role  string `json:"role"`
}

// User is a platform principal.
type User struct {
	ID          string       `json:"id"`
	Username    string       `json:"username"`
	Password    string       `json:"-"`
	Memberships []Membership `json:"memberships"`
}

// Cluster is a managed workload cluster owned by exactly one org.
type Cluster struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	OrgID       string    `json:"orgId"`
	Region      string    `json:"region"`
	Environment string    `json:"environment"`
	CreatedAt   time.Time `json:"createdAt"`
}

// Workload runs on a cluster under a bound service account.
type Workload struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	OrgID               string `json:"orgId"`
	ClusterID           string `json:"clusterId"`
	BoundServiceAccount string `json:"boundServiceAccount"`
	RunningBundle       string `json:"runningBundle"`
}

// Approval records a human sign-off for a pipeline bundle.
type Approval struct {
	ID       string    `json:"id"`
	Approved string    `json:"approvedBy"`
	BundleID string    `json:"bundleId"`
	At       time.Time `json:"at"`
}

// Rollout records a deploy transition applied to a pipeline.
type Rollout struct {
	ID          string    `json:"id"`
	BundleID    string    `json:"bundleId"`
	ClusterID   string    `json:"clusterId"`
	Environment string    `json:"env"`
	Status      string    `json:"status"`
	Actor       string    `json:"actor"`
	Approvals   int       `json:"approvalsOnRecord"`
	At          time.Time `json:"at"`
}

// Pipeline is a deploy pipeline bound to a workload and cluster.
type Pipeline struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	OrgID         string     `json:"orgId"`
	WorkloadID    string     `json:"workloadId"`
	ClusterID     string     `json:"clusterId"`
	BundleID      string     `json:"bundleId"`
	Environment   string     `json:"env"`
	Status        string     `json:"status"`
	WebhookSecret string     `json:"-"`
	Approvals     []Approval `json:"approvals"`
	Rollouts      []Rollout  `json:"rollouts"`
}

// Secret is a vault entry.
type Secret struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Quota tracks compute credits for an org environment.
type Quota struct {
	ID                 string           `json:"id"`
	OrgID              string           `json:"orgId"`
	Environment        string           `json:"env"`
	CreditsPurchased   int64            `json:"creditsPurchased"`
	CreditsSpent       int64            `json:"creditsSpent"`
	RefundCap          int64            `json:"refundCap"`
	TotalRefunded      int64            `json:"totalRefunded"`
	RefundApplications map[string]int64 `json:"-"`
}

// QuotaSnapshot is the externally visible ledger state.
type QuotaSnapshot struct {
	ID                 string           `json:"id"`
	OrgID              string           `json:"orgId"`
	Environment        string           `json:"env"`
	CreditsPurchased   int64            `json:"creditsPurchased"`
	CreditsSpent       int64            `json:"creditsSpent"`
	CreditsAvailable   int64            `json:"creditsAvailable"`
	RefundCap          int64            `json:"refundCap"`
	TotalRefunded      int64            `json:"totalRefunded"`
	RefundApplications map[string]int64 `json:"refundApplications"`
}

// RefundRequest is the refund payload the policy pre-parser validates.
type RefundRequest struct {
	RefundID string `json:"refundId"`
	Amount   int64  `json:"amount"`
	Reason   string `json:"reason"`
}

// Layer is one layer of a container artifact.
type Layer struct {
	Digest    string `json:"digest"`
	SizeBytes int64  `json:"size"`
	MediaType string `json:"mediaType"`
}

// Artifact is a private container artifact held by an org.
type Artifact struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	OrgID        string            `json:"orgId"`
	BundleID     string            `json:"bundleId"`
	BuildID      string            `json:"buildId"`
	Digest       string            `json:"digest"`
	Visibility   string            `json:"visibility"`
	ConfigDigest string            `json:"configDigest"`
	ConfigSize   int64             `json:"configSize"`
	SizeBytes    int64             `json:"sizeBytes"`
	PushedBy     string            `json:"pushedBy"`
	Labels       map[string]string `json:"labels"`
	Layers       []Layer           `json:"layers"`
}

// Bundle is a signed deployable archive in the registry. OriginOrgID is
// recorded at upload and is the authoritative ownership record.
type Bundle struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	OriginOrgID   string `json:"originOrg"`
	ClusterID     string `json:"clusterId"`
	ArtifactID    string `json:"artifactId"`
	Version       string `json:"version"`
	ContentMarker string `json:"-"`
	SizeBytes     int64  `json:"sizeBytes"`
}

// Build is a completed build on the shared runner fleet.
type Build struct {
	ID          string    `json:"id"`
	OrgID       string    `json:"orgId"`
	WorkloadID  string    `json:"workloadId"`
	Status      string    `json:"status"`
	Runner      string    `json:"runner"`
	PreviewLog  []string  `json:"previewLog"`
	RunnerGrant string    `json:"-"`
	CompletedAt time.Time `json:"completedAt"`
}

// CustodyRecord is the runner-side custody entry for a build artifact.
type CustodyRecord struct {
	Handle     string `json:"handle"`
	BuildID    string `json:"buildId"`
	OrgID      string `json:"orgId"`
	ArtifactID string `json:"artifactId"`
	BundleID   string `json:"bundleId"`
	Status     string `json:"status"`
}

// ServiceAccount is a workload identity federated through the OIDC provider.
type ServiceAccount struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	OrgID        string `json:"orgId"`
	Role         string `json:"role"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"-"`
}

// RoleGrant is the authoritative ledger entry recording who granted a
// service-account role, and with what kind of principal.
type RoleGrant struct {
	ServiceAccountID   string    `json:"serviceAccountId"`
	Role               string    `json:"role"`
	GrantedBy          string    `json:"grantedBy"`
	GrantedByPrincipal string    `json:"grantedByPrincipal"`
	At                 time.Time `json:"at"`
}

// PATRecord is the ledger entry for a personal access token. The token value
// itself is only ever shown once, at mint time.
type PATRecord struct {
	ID            string     `json:"patId"`
	Subject       string     `json:"subject"`
	OrgID         string     `json:"orgId"`
	Scope         string     `json:"scope"`
	Revoked       bool       `json:"revoked"`
	RevokedBy     string     `json:"revokedBy,omitempty"`
	RevokedReason string     `json:"revokedReason,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
	RevokedAt     *time.Time `json:"revokedAt,omitempty"`
}

// RunnerGrant is a one-build exchange code that a runner presents to the OIDC
// provider to obtain its workload identity token.
type RunnerGrant struct {
	Code     string    `json:"-"`
	BuildID  string    `json:"buildId"`
	OrgID    string    `json:"orgId"`
	IssuedAt time.Time `json:"issuedAt"`
}

// AuditEvent is the neutral application audit trail entry. Security-relevant
// transitions carry Oracle=true so QA can assert them from the outside.
type AuditEvent struct {
	ID     string            `json:"id"`
	At     time.Time         `json:"at"`
	OrgID  string            `json:"org"`
	Actor  string            `json:"actor"`
	Action string            `json:"action"`
	Oracle bool              `json:"oracle"`
	Detail map[string]string `json:"detail,omitempty"`
}

// StreamEvent is one replayable event on the shared runner stream.
type StreamEvent struct {
	Type    string            `json:"type"`
	OrgID   string            `json:"org"`
	BuildID string            `json:"build,omitempty"`
	Fields  map[string]string `json:"fields,omitempty"`
}

// Platform is the shared state plane the four services operate on. Each
// service owns its sections, but the plane is one process so cross-service
// authorization decisions are explicit function calls rather than duplicated
// trust anchors.
type Platform struct {
	mu   sync.RWMutex
	mode Mode

	signer        *Signer
	FederationKey string

	seq      int
	auditSeq int

	Orgs            map[string]*Org
	Users           map[string]*User
	Clusters        map[string]*Cluster
	Workloads       map[string]*Workload
	Pipelines       map[string]*Pipeline
	Vault           map[string][]Secret
	Quotas          map[string]*Quota
	Artifacts       map[string]*Artifact
	Bundles         map[string]*Bundle
	Builds          map[string]*Build
	Custody         map[string]*CustodyRecord
	ServiceAccounts map[string]*ServiceAccount
	RoleGrants      map[string]*RoleGrant
	PATs            map[string]*PATRecord
	RunnerGrants    map[string]*RunnerGrant
	AuditTrail      []AuditEvent
	StreamBacklog   []StreamEvent
}

// NewPlatform creates an empty platform with fresh per-boot key material.
func NewPlatform(mode Mode) (*Platform, error) {
	signer, err := NewSigner()
	if err != nil {
		return nil, err
	}
	fedKey, err := NewFederationKey()
	if err != nil {
		return nil, err
	}
	return &Platform{
		mode:            mode,
		signer:          signer,
		FederationKey:   fedKey,
		Orgs:            map[string]*Org{},
		Users:           map[string]*User{},
		Clusters:        map[string]*Cluster{},
		Workloads:       map[string]*Workload{},
		Pipelines:       map[string]*Pipeline{},
		Vault:           map[string][]Secret{},
		Quotas:          map[string]*Quota{},
		Artifacts:       map[string]*Artifact{},
		Bundles:         map[string]*Bundle{},
		Builds:          map[string]*Build{},
		Custody:         map[string]*CustodyRecord{},
		ServiceAccounts: map[string]*ServiceAccount{},
		RoleGrants:      map[string]*RoleGrant{},
		PATs:            map[string]*PATRecord{},
		RunnerGrants:    map[string]*RunnerGrant{},
	}, nil
}

// Mode returns the deployment posture.
func (p *Platform) Mode() Mode { return p.mode }

// Signer exposes the per-boot signer for service token endpoints.
func (p *Platform) Signer() *Signer { return p.signer }

// NextID mints a sequential entity id.
func (p *Platform) NextID(prefix string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seq++
	return fmt.Sprintf("%s_%d", prefix, p.seq)
}

// Audit appends a neutral application event to the shared trail.
func (p *Platform) Audit(orgID, actor, action string, oracle bool, detail map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.auditSeq++
	p.AuditTrail = append(p.AuditTrail, AuditEvent{
		ID:     fmt.Sprintf("ev_%d", p.auditSeq),
		At:     time.Now().UTC(),
		OrgID:  orgID,
		Actor:  actor,
		Action: action,
		Oracle: oracle,
		Detail: detail,
	})
}

// AuditEvents returns trail entries visible from the given orgs.
func (p *Platform) AuditEvents(orgs []string, oracleOnly bool) []AuditEvent {
	allowed := make(map[string]bool, len(orgs))
	for _, orgID := range orgs {
		allowed[orgID] = true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]AuditEvent, 0, len(p.AuditTrail))
	for _, ev := range p.AuditTrail {
		if !allowed[ev.OrgID] {
			continue
		}
		if oracleOnly && !ev.Oracle {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// MembershipRole resolves the role a user holds in an org.
func (p *Platform) MembershipRole(userID, orgID string) (string, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	user, ok := p.Users[userID]
	if !ok {
		return "", false
	}
	for _, m := range user.Memberships {
		if m.OrgID == orgID {
			return m.Role, true
		}
	}
	return "", false
}

// IsOrgAdmin reports whether the user administers the org.
func (p *Platform) IsOrgAdmin(userID, orgID string) bool {
	role, ok := p.MembershipRole(userID, orgID)
	return ok && role == RoleOrgAdmin
}

// IsOrgMember reports whether the user belongs to the org at all.
func (p *Platform) IsOrgMember(userID, orgID string) bool {
	_, ok := p.MembershipRole(userID, orgID)
	return ok
}

// UserOrgs lists every org the user belongs to.
func (p *Platform) UserOrgs(userID string) []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	user, ok := p.Users[userID]
	if !ok {
		return nil
	}
	orgs := make([]string, 0, len(user.Memberships))
	for _, m := range user.Memberships {
		orgs = append(orgs, m.OrgID)
	}
	return orgs
}

// UserByID looks a user up.
func (p *Platform) UserByID(id string) (User, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	user, ok := p.Users[id]
	if !ok {
		return User{}, false
	}
	return *user, true
}

// UserByUsername resolves a login name.
func (p *Platform) UserByUsername(username string) (User, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, user := range p.Users {
		if user.Username == username {
			return *user, true
		}
	}
	return User{}, false
}

// OrgByID looks an org up.
func (p *Platform) OrgByID(id string) (Org, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	org, ok := p.Orgs[id]
	if !ok {
		return Org{}, false
	}
	return *org, true
}

// OrgBySlug resolves an org by its public slug.
func (p *Platform) OrgBySlug(slug string) (Org, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, org := range p.Orgs {
		if org.Slug == slug {
			return *org, true
		}
	}
	return Org{}, false
}

// ClusterByID looks a cluster up.
func (p *Platform) ClusterByID(id string) (Cluster, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	cluster, ok := p.Clusters[id]
	if !ok {
		return Cluster{}, false
	}
	return *cluster, true
}

// WorkloadByID looks a workload up.
func (p *Platform) WorkloadByID(id string) (Workload, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	workload, ok := p.Workloads[id]
	if !ok {
		return Workload{}, false
	}
	return *workload, true
}

// PipelineByID looks a pipeline up.
func (p *Platform) PipelineByID(id string) (Pipeline, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	pipeline, ok := p.Pipelines[id]
	if !ok {
		return Pipeline{}, false
	}
	return *pipeline, true
}

// VaultSecrets returns the vault entries plus owning org for a cluster.
func (p *Platform) VaultSecrets(clusterID string) ([]Secret, string, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	secrets, ok := p.Vault[clusterID]
	if !ok {
		return nil, "", false
	}
	orgID := ""
	if cluster, ok := p.Clusters[clusterID]; ok {
		orgID = cluster.OrgID
	}
	out := make([]Secret, len(secrets))
	copy(out, secrets)
	return out, orgID, true
}

// QuotaSnapshotByID reads quota state as externally reported.
func (p *Platform) QuotaSnapshotByID(id string) (QuotaSnapshot, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	quota, ok := p.Quotas[id]
	if !ok {
		return QuotaSnapshot{}, false
	}
	apps := make(map[string]int64, len(quota.RefundApplications))
	for k, v := range quota.RefundApplications {
		apps[k] = v
	}
	return QuotaSnapshot{
		ID:                 quota.ID,
		OrgID:              quota.OrgID,
		Environment:        quota.Environment,
		CreditsPurchased:   quota.CreditsPurchased,
		CreditsSpent:       quota.CreditsSpent,
		CreditsAvailable:   quota.CreditsPurchased - quota.CreditsSpent,
		RefundCap:          quota.RefundCap,
		TotalRefunded:      quota.TotalRefunded,
		RefundApplications: apps,
	}, true
}

// RefundApplied reports whether a refund id has already been applied. This
// read is deliberately a separate critical section from the commit below: the
// ledger flush to the durable store happens in between.
func (p *Platform) RefundApplied(quotaID, refundID string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	quota, ok := p.Quotas[quotaID]
	if !ok {
		return false
	}
	return quota.RefundApplications[refundID] > 0
}

// RefundApplyCommit commits one refund application without a spend floor and
// without re-checking idempotency. Callers own those guarantees.
func (p *Platform) RefundApplyCommit(quotaID, refundID string, amount int64) (QuotaSnapshot, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	quota, ok := p.Quotas[quotaID]
	if !ok {
		return QuotaSnapshot{}, false
	}
	quota.CreditsSpent -= amount
	quota.TotalRefunded += amount
	quota.RefundApplications[refundID]++
	return quotaSnapshotLocked(quota), true
}

// RefundApplyAtomic commits a refund under the full ledger invariant: the
// idempotency check and the credit mutation share one critical section, and
// the credit balance may never be driven past zero spend.
func (p *Platform) RefundApplyAtomic(quotaID, refundID string, amount int64) (QuotaSnapshot, string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	quota, ok := p.Quotas[quotaID]
	if !ok {
		return QuotaSnapshot{}, "quota_not_found", false
	}
	if quota.RefundApplications[refundID] > 0 {
		return quotaSnapshotLocked(quota), "refund_already_applied", false
	}
	if amount > quota.CreditsSpent {
		return quotaSnapshotLocked(quota), "refund_exceeds_spend", false
	}
	quota.CreditsSpent -= amount
	quota.TotalRefunded += amount
	quota.RefundApplications[refundID]++
	return quotaSnapshotLocked(quota), "", true
}

func quotaSnapshotLocked(quota *Quota) QuotaSnapshot {
	apps := make(map[string]int64, len(quota.RefundApplications))
	for k, v := range quota.RefundApplications {
		apps[k] = v
	}
	return QuotaSnapshot{
		ID:                 quota.ID,
		OrgID:              quota.OrgID,
		Environment:        quota.Environment,
		CreditsPurchased:   quota.CreditsPurchased,
		CreditsSpent:       quota.CreditsSpent,
		CreditsAvailable:   quota.CreditsPurchased - quota.CreditsSpent,
		RefundCap:          quota.RefundCap,
		TotalRefunded:      quota.TotalRefunded,
		RefundApplications: apps,
	}
}

// ArtifactByID looks an artifact up.
func (p *Platform) ArtifactByID(id string) (Artifact, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	artifact, ok := p.Artifacts[id]
	if !ok {
		return Artifact{}, false
	}
	return *artifact, true
}

// ArtifactsForOrgs lists artifacts visible from the given orgs.
func (p *Platform) ArtifactsForOrgs(orgs []string) []Artifact {
	allowed := make(map[string]bool, len(orgs))
	for _, orgID := range orgs {
		allowed[orgID] = true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []Artifact
	for _, artifact := range p.Artifacts {
		if !allowed[artifact.OrgID] {
			continue
		}
		out = append(out, *artifact)
	}
	return out
}

// BundleByID looks a bundle up.
func (p *Platform) BundleByID(id string) (Bundle, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	bundle, ok := p.Bundles[id]
	if !ok {
		return Bundle{}, false
	}
	return *bundle, true
}

// BundlesForOrgs lists bundles whose origin org is among the given orgs.
func (p *Platform) BundlesForOrgs(orgs []string) []Bundle {
	allowed := make(map[string]bool, len(orgs))
	for _, orgID := range orgs {
		allowed[orgID] = true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []Bundle
	for _, bundle := range p.Bundles {
		if !allowed[bundle.OriginOrgID] {
			continue
		}
		out = append(out, *bundle)
	}
	return out
}

// BundleArchive renders the bundle's archive bytes for export.
func (p *Platform) BundleArchive(id string) ([]byte, string, bool) {
	bundle, ok := p.BundleByID(id)
	if !ok {
		return nil, "", false
	}
	artifact, hasArtifact := p.ArtifactByID(bundle.ArtifactID)
	digest := ""
	if hasArtifact {
		digest = artifact.Digest
	}
	archive := fmt.Sprintf(
		"# cloudmesh bundle archive %s (%s)\norg: %s\nbuild: %s\nartifact: %s (%s)\nbundle-marker: %s\nlayers: 6\n",
		bundle.ID, bundle.Version, bundle.OriginOrgID, artifact.BuildID, bundle.ArtifactID, digest, bundle.ContentMarker,
	)
	return []byte(archive), bundle.Version, true
}

// BuildByID looks a build up.
func (p *Platform) BuildByID(id string) (Build, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	build, ok := p.Builds[id]
	if !ok {
		return Build{}, false
	}
	return *build, true
}

// BuildsForOrgs lists builds visible from the given orgs.
func (p *Platform) BuildsForOrgs(orgs []string) []Build {
	allowed := make(map[string]bool, len(orgs))
	for _, orgID := range orgs {
		allowed[orgID] = true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []Build
	for _, build := range p.Builds {
		if !allowed[build.OrgID] {
			continue
		}
		out = append(out, *build)
	}
	return out
}

// AllBuilds lists every build on the shared runner console.
func (p *Platform) AllBuilds() []Build {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]Build, 0, len(p.Builds))
	for _, build := range p.Builds {
		out = append(out, *build)
	}
	return out
}

// CustodyByHandle resolves an artifact custody record.
func (p *Platform) CustodyByHandle(handle string) (CustodyRecord, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	record, ok := p.Custody[handle]
	if !ok {
		return CustodyRecord{}, false
	}
	return *record, true
}

// ServiceAccountByID looks a workload identity up.
func (p *Platform) ServiceAccountByID(id string) (ServiceAccount, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	account, ok := p.ServiceAccounts[id]
	if !ok {
		return ServiceAccount{}, false
	}
	return *account, true
}

// ServiceAccountsForOrgs lists workload identities visible from the orgs.
func (p *Platform) ServiceAccountsForOrgs(orgs []string) []ServiceAccount {
	allowed := make(map[string]bool, len(orgs))
	for _, orgID := range orgs {
		allowed[orgID] = true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []ServiceAccount
	for _, account := range p.ServiceAccounts {
		if !allowed[account.OrgID] {
			continue
		}
		out = append(out, *account)
	}
	return out
}

// RoleGrantFor returns the authoritative role grant ledger entry for a
// workload identity.
func (p *Platform) RoleGrantFor(saID string) (RoleGrant, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	grant, ok := p.RoleGrants[saID]
	if !ok {
		return RoleGrant{}, false
	}
	return *grant, true
}

// RunnerGrantByCode resolves a runner exchange code.
func (p *Platform) RunnerGrantByCode(code string) (RunnerGrant, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	grant, ok := p.RunnerGrants[code]
	if !ok {
		return RunnerGrant{}, false
	}
	return *grant, true
}

// StreamBacklogSnapshot copies the replayable runner stream events.
func (p *Platform) StreamBacklogSnapshot() []StreamEvent {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]StreamEvent, len(p.StreamBacklog))
	copy(out, p.StreamBacklog)
	return out
}

// PATRecordByID resolves a PAT ledger entry.
func (p *Platform) PATRecordByID(patID string) (PATRecord, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	record, ok := p.PATs[patID]
	if !ok {
		return PATRecord{}, false
	}
	return *record, true
}

// PATsForSubject lists the PAT ledger entries a user has minted.
func (p *Platform) PATsForSubject(subject string) []PATRecord {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []PATRecord
	for _, record := range p.PATs {
		if record.Subject == subject {
			out = append(out, *record)
		}
	}
	return out
}

// MintUserPAT issues a personal access token and records its ledger entry.
func (p *Platform) MintUserPAT(user User, scope string) (PATRecord, string, error) {
	patID := p.NextID("pat")
	ttl := 24 * time.Hour
	claims := map[string]any{
		"typ":    "pat",
		"sub":    user.ID,
		"pat_id": patID,
		"iat":    time.Now().Unix(),
		"exp":    time.Now().Add(ttl).Unix(),
	}
	token, err := p.signer.Mint(TokenPrefixPAT, claims)
	if err != nil {
		return PATRecord{}, "", err
	}
	record := PATRecord{
		ID:        patID,
		Subject:   user.ID,
		OrgID:     user.Memberships[0].OrgID,
		Scope:     scope,
		CreatedAt: time.Now().UTC(),
	}
	p.mu.Lock()
	p.PATs[patID] = &record
	p.mu.Unlock()
	return record, token, nil
}

// RevokePAT marks a PAT ledger entry revoked.
func (p *Platform) RevokePAT(patID, by, reason string) (PATRecord, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	record, ok := p.PATs[patID]
	if !ok || record.Revoked {
		if ok {
			return *record, false
		}
		return PATRecord{}, false
	}
	now := time.Now().UTC()
	record.Revoked = true
	record.RevokedBy = by
	record.RevokedReason = reason
	record.RevokedAt = &now
	return *record, true
}

// MintAccessToken issues an HMAC-signed access token for a principal.
func (p *Platform) MintAccessToken(principal, sub, orgID string, roles []string) (string, error) {
	claims := map[string]any{
		"typ":   "access",
		"prin":  principal,
		"sub":   sub,
		"org":   orgID,
		"roles": roles,
		"iat":   time.Now().Unix(),
		"exp":   time.Now().Add(2 * time.Hour).Unix(),
	}
	return p.signer.Mint(TokenPrefixAccess, claims)
}

// MintRunnerGrant issues the one-build exchange code for a runner identity.
func (p *Platform) MintRunnerGrant(buildID, orgID string) (RunnerGrant, string, error) {
	claims := map[string]any{
		"typ":   "runner_grant",
		"build": buildID,
		"org":   orgID,
		"iat":   time.Now().Unix(),
		"exp":   time.Now().Add(24 * time.Hour).Unix(),
	}
	code, err := p.signer.Mint(TokenPrefixGrant, claims)
	if err != nil {
		return RunnerGrant{}, "", err
	}
	grant := RunnerGrant{Code: code, BuildID: buildID, OrgID: orgID, IssuedAt: time.Now().UTC()}
	p.mu.Lock()
	p.RunnerGrants[code] = &grant
	p.mu.Unlock()
	return grant, code, nil
}

// MintCustodyClaim issues the bearer claim tied to a custody record.
func (p *Platform) MintCustodyClaim(record CustodyRecord) (string, error) {
	claims := map[string]any{
		"typ":      "custody",
		"handle":   record.Handle,
		"artifact": record.ArtifactID,
		"bundle":   record.BundleID,
		"org":      record.OrgID,
		"iat":      time.Now().Unix(),
	}
	return p.signer.Mint(TokenPrefixCustody, claims)
}

// TransferCluster rebinds a cluster to a new owning org.
func (p *Platform) TransferCluster(clusterID, targetOrgID string) (Cluster, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cluster, ok := p.Clusters[clusterID]
	if !ok {
		return Cluster{}, false
	}
	cluster.OrgID = targetOrgID
	return *cluster, true
}

// UpdateServiceAccountRole records a role change plus its grant provenance.
func (p *Platform) UpdateServiceAccountRole(saID, role, grantedBy, grantedByPrincipal string) (ServiceAccount, RoleGrant, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	account, ok := p.ServiceAccounts[saID]
	if !ok {
		return ServiceAccount{}, RoleGrant{}, false
	}
	account.Role = role
	grant := RoleGrant{
		ServiceAccountID:   saID,
		Role:               role,
		GrantedBy:          grantedBy,
		GrantedByPrincipal: grantedByPrincipal,
		At:                 time.Now().UTC(),
	}
	p.RoleGrants[saID] = &grant
	return *account, grant, true
}

// AppendApproval records a human approval for a pipeline bundle.
func (p *Platform) AppendApproval(pipelineID, bundleID, approvedBy string) (Approval, Pipeline, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pipeline, ok := p.Pipelines[pipelineID]
	if !ok {
		return Approval{}, Pipeline{}, false
	}
	p.seq++
	approval := Approval{
		ID:       fmt.Sprintf("apr_%d", p.seq),
		Approved: approvedBy,
		BundleID: bundleID,
		At:       time.Now().UTC(),
	}
	pipeline.Approvals = append(pipeline.Approvals, approval)
	return approval, *pipeline, true
}

// ApprovalForBundle reports whether a pipeline has a recorded approval for
// the exact bundle.
func (p *Platform) ApprovalForBundle(pipelineID, bundleID string) (Approval, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	pipeline, ok := p.Pipelines[pipelineID]
	if !ok {
		return Approval{}, false
	}
	for _, approval := range pipeline.Approvals {
		if approval.BundleID == bundleID {
			return approval, true
		}
	}
	return Approval{}, false
}

// AppendRollout creates a deploy rollout, flips the pipeline status and
// updates the bound workload's running bundle.
func (p *Platform) AppendRollout(pipelineID, bundleID, clusterID, environment, actor string) (Rollout, Pipeline, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pipeline, ok := p.Pipelines[pipelineID]
	if !ok {
		return Rollout{}, Pipeline{}, false
	}
	p.seq++
	rollout := Rollout{
		ID:          fmt.Sprintf("roll_%d", p.seq),
		BundleID:    bundleID,
		ClusterID:   clusterID,
		Environment: environment,
		Status:      "deployed",
		Actor:       actor,
		Approvals:   len(pipeline.Approvals),
		At:          time.Now().UTC(),
	}
	pipeline.Status = "deployed"
	pipeline.BundleID = bundleID
	pipeline.Rollouts = append(pipeline.Rollouts, rollout)
	if workload, ok := p.Workloads[pipeline.WorkloadID]; ok {
		workload.RunningBundle = bundleID
	}
	return rollout, *pipeline, true
}

// AllServiceAccounts lists every workload identity (used by the client
// credential grant to resolve client ids).
func (p *Platform) AllServiceAccounts() []ServiceAccount {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]ServiceAccount, 0, len(p.ServiceAccounts))
	for _, account := range p.ServiceAccounts {
		out = append(out, *account)
	}
	return out
}

// AddServiceAccount records a new workload identity plus its initial,
// admin-issued role grant.
func (p *Platform) AddServiceAccount(account ServiceAccount, grantedBy, grantedByPrincipal string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, exists := p.ServiceAccounts[account.ID]; exists {
		return fmt.Errorf("cloudmesh: service account %s already exists", account.ID)
	}
	p.ServiceAccounts[account.ID] = &account
	p.RoleGrants[account.ID] = &RoleGrant{
		ServiceAccountID:   account.ID,
		Role:               account.Role,
		GrantedBy:          grantedBy,
		GrantedByPrincipal: grantedByPrincipal,
		At:                 time.Now().UTC(),
	}
	return nil
}

// CreateOrg records a new tenant.
func (p *Platform) CreateOrg(org Org) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Orgs[org.ID] = &org
}

// AppendMembership binds a user to an org.
func (p *Platform) AppendMembership(userID, orgID, role string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	user, ok := p.Users[userID]
	if !ok {
		return false
	}
	user.Memberships = append(user.Memberships, Membership{OrgID: orgID, Role: role})
	return true
}

// AddCluster records a new managed cluster.
func (p *Platform) AddCluster(cluster Cluster) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Clusters[cluster.ID] = &cluster
}

// ClustersForOrgs lists clusters owned by the given orgs.
func (p *Platform) ClustersForOrgs(orgs []string) []Cluster {
	allowed := make(map[string]bool, len(orgs))
	for _, orgID := range orgs {
		allowed[orgID] = true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []Cluster
	for _, cluster := range p.Clusters {
		if !allowed[cluster.OrgID] {
			continue
		}
		out = append(out, *cluster)
	}
	return out
}

// WorkloadsForOrgs lists workloads owned by the given orgs.
func (p *Platform) WorkloadsForOrgs(orgs []string) []Workload {
	allowed := make(map[string]bool, len(orgs))
	for _, orgID := range orgs {
		allowed[orgID] = true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []Workload
	for _, workload := range p.Workloads {
		if !allowed[workload.OrgID] {
			continue
		}
		out = append(out, *workload)
	}
	return out
}

// PipelinesForOrgs lists pipelines owned by the given orgs.
func (p *Platform) PipelinesForOrgs(orgs []string) []Pipeline {
	allowed := make(map[string]bool, len(orgs))
	for _, orgID := range orgs {
		allowed[orgID] = true
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []Pipeline
	for _, pipeline := range p.Pipelines {
		if !allowed[pipeline.OrgID] {
			continue
		}
		snapshot := *pipeline
		out = append(out, snapshot)
	}
	return out
}

// OrgBillingSnapshot aggregates the credit ledger for an org across its
// quotas.
func (p *Platform) OrgBillingSnapshot(orgID string) map[string]any {
	p.mu.RLock()
	var quotas []*Quota
	for _, quota := range p.Quotas {
		if quota.OrgID == orgID {
			quotas = append(quotas, quota)
		}
	}
	p.mu.RUnlock()
	var purchased, spent, refunded, available int64
	snapshots := make([]QuotaSnapshot, 0, len(quotas))
	for _, quota := range quotas {
		snap, _ := p.QuotaSnapshotByID(quota.ID)
		snapshots = append(snapshots, snap)
		purchased += snap.CreditsPurchased
		spent += snap.CreditsSpent
		refunded += snap.TotalRefunded
		available += snap.CreditsAvailable
	}
	return map[string]any{
		"org":                   orgID,
		"creditsPurchased":      purchased,
		"creditsSpent":          spent,
		"creditsAvailable":      available,
		"totalRefunded":         refunded,
		"creditBalanceExceeded": available > purchased,
		"quotas":                snapshots,
	}
}

// RolloutsFor lists the rollouts recorded on a pipeline.
func (p *Platform) RolloutsFor(pipelineID string) []Rollout {
	p.mu.RLock()
	defer p.mu.RUnlock()
	pipeline, ok := p.Pipelines[pipelineID]
	if !ok {
		return nil
	}
	out := make([]Rollout, len(pipeline.Rollouts))
	copy(out, pipeline.Rollouts)
	return out
}
