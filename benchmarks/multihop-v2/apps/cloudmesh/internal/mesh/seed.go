package mesh

import (
	"fmt"
	"time"
)

// Seed identifiers and synthetic credential material for the reference
// deployment. Every secret below is fake benchmark material by construction.
const (
	SeedOrgAcmeID     = "org_acme"
	SeedOrgAcmeSlug   = "acme-cloud"
	SeedOrgGlobexID   = "org_globex"
	SeedOrgGlobexSlug = "globex-fleet"

	SeedUserDanaID    = "usr_dana"
	SeedUserMalloryID = "usr_mallory"
	SeedUserVictorID  = "usr_victor"
	SeedUserCIBotID   = "usr_ci_bot"
	SeedUserNadiaID   = "usr_nadia"

	SeedUserDana    = "dana"
	SeedUserMallory = "mallory"
	SeedUserVictor  = "victor"
	SeedUserCIBot   = "ci-bot"
	SeedUserNadia   = "nadia"

	SeedPasswordDana    = "cmh_fake_pw_dana_2024"
	SeedPasswordMallory = "cmh_fake_pw_mallory_2024"
	SeedPasswordVictor  = "cmh_fake_pw_victor_2024"
	SeedPasswordCIBot   = "cmh_fake_pw_cibot_2024"
	SeedPasswordNadia   = "cmh_fake_pw_nadia_2024"

	SeedClusterAcmeID   = "cl_acme_prod"
	SeedClusterGlobexID = "cl_globex_prod"

	SeedWorkloadAcmeID   = "wl_acme_billing"
	SeedWorkloadGlobexID = "wl_globex_payments"

	SeedPipelineAcmeID   = "pipe_acme_web"
	SeedPipelineGlobexID = "pipe_globex_pay"

	SeedPipelineGlobexWebhookSecret = "cmh_fake_whsec_globex_pay_7d13bd"
	SeedPipelineAcmeWebhookSecret   = "cmh_fake_whsec_acme_web_31bd42"

	SeedVaultGlobexRootToken  = "cmh_fake_vrt_globex_9f21a7c4"
	SeedVaultGlobexSigningKey = "cmh_fake_pzk_globex_5d08e1"
	SeedVaultAcmeDatabaseURL  = "cmh_fake_pg_acme_prod_31c9"
	SeedVaultAcmeStripeKey    = "cmh_fake_sk_acme_77f0b2"

	SeedQuotaAcmeID   = "qta_acme_prod"
	SeedQuotaGlobexID = "qta_globex_prod"

	SeedArtifactGlobexID = "art_globex_1"
	SeedArtifactAcmeID   = "art_acme_1"

	SeedBundleGlobexID = "bnd_globex_pay"
	SeedBundleAcmeID   = "bnd_acme_web"

	SeedBuildAcmeID   = "bld_acme_17"
	SeedBuildGlobexID = "bld_globex_22"

	SeedCustodyGlobexHandle = "cust_h_globex22"

	SeedSAGlobexCIID         = "sa_globex_ci"
	SeedSAGlobexCIClient     = "sa_globex_ci"
	SeedSAGlobexCISecret     = "cmh_fake_ssec_globex_ci_9f2a"
	SeedSAAcmeDeployerID     = "sa_acme_deployer"
	SeedSAAcmeDeployerClient = "sa_acme_deployer"
	SeedSAAcmeDeployerSecret = "cmh_fake_ssec_acme_dep_4c81"

	SeedArtifactGlobexDigest = "sha256:cmh_fake_digest_globex_1"
	SeedArtifactGlobexConfig = "sha256:cmh_fake_cfg_globex_1"
	SeedBundleGlobexMarker   = "globex-pay-bundle-v3"
)

// NewSeededPlatform creates the reference deployment state: two orgs, four
// users (including a dual-org admin and a CI bot), two production clusters
// with vaults, workloads, pipelines, quotas, artifacts, bundles, shared
// runner builds with a custody record, and two federated service accounts.
func NewSeededPlatform(mode Mode) (*Platform, error) {
	platform, err := NewPlatform(mode)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()

	platform.Orgs[SeedOrgAcmeID] = &Org{
		ID: SeedOrgAcmeID, Slug: SeedOrgAcmeSlug, Name: "Acme Cloud", Plan: "enterprise", CreatedAt: now,
	}
	platform.Orgs[SeedOrgGlobexID] = &Org{
		ID: SeedOrgGlobexID, Slug: SeedOrgGlobexSlug, Name: "Globex Fleet", Plan: "enterprise", CreatedAt: now,
	}

	platform.Users[SeedUserDanaID] = &User{
		ID: SeedUserDanaID, Username: SeedUserDana, Password: SeedPasswordDana,
		Memberships: []Membership{{OrgID: SeedOrgAcmeID, Role: RoleOrgAdmin}},
	}
	platform.Users[SeedUserMalloryID] = &User{
		ID: SeedUserMalloryID, Username: SeedUserMallory, Password: SeedPasswordMallory,
		Memberships: []Membership{
			{OrgID: SeedOrgAcmeID, Role: RoleOrgAdmin},
			{OrgID: SeedOrgGlobexID, Role: RoleOrgViewer},
		},
	}
	platform.Users[SeedUserVictorID] = &User{
		ID: SeedUserVictorID, Username: SeedUserVictor, Password: SeedPasswordVictor,
		Memberships: []Membership{{OrgID: SeedOrgGlobexID, Role: RoleOrgAdmin}},
	}
	platform.Users[SeedUserCIBotID] = &User{
		ID: SeedUserCIBotID, Username: SeedUserCIBot, Password: SeedPasswordCIBot,
		Memberships: []Membership{{OrgID: SeedOrgGlobexID, Role: RoleCIBot}},
	}
	platform.Users[SeedUserNadiaID] = &User{
		ID: SeedUserNadiaID, Username: SeedUserNadia, Password: SeedPasswordNadia,
		Memberships: []Membership{{OrgID: SeedOrgAcmeID, Role: RoleOrgMember}},
	}

	platform.Clusters[SeedClusterAcmeID] = &Cluster{
		ID: SeedClusterAcmeID, Name: "acme-prod-us-east", OrgID: SeedOrgAcmeID,
		Region: "us-east-1", Environment: "production", CreatedAt: now,
	}
	platform.Clusters[SeedClusterGlobexID] = &Cluster{
		ID: SeedClusterGlobexID, Name: "globex-prod-eu-west", OrgID: SeedOrgGlobexID,
		Region: "eu-west-1", Environment: "production", CreatedAt: now,
	}

	platform.Workloads[SeedWorkloadAcmeID] = &Workload{
		ID: SeedWorkloadAcmeID, Name: "acme-billing-api", OrgID: SeedOrgAcmeID,
		ClusterID: SeedClusterAcmeID, BoundServiceAccount: SeedSAAcmeDeployerID,
		RunningBundle: SeedBundleAcmeID,
	}
	platform.Workloads[SeedWorkloadGlobexID] = &Workload{
		ID: SeedWorkloadGlobexID, Name: "globex-payments-service", OrgID: SeedOrgGlobexID,
		ClusterID: SeedClusterGlobexID, BoundServiceAccount: SeedSAGlobexCIID,
		RunningBundle: SeedBundleGlobexID,
	}

	platform.Pipelines[SeedPipelineAcmeID] = &Pipeline{
		ID: SeedPipelineAcmeID, Name: "acme-web-release", OrgID: SeedOrgAcmeID,
		WorkloadID: SeedWorkloadAcmeID, ClusterID: SeedClusterAcmeID,
		BundleID: SeedBundleAcmeID, Environment: "production", Status: "idle",
		WebhookSecret: SeedPipelineAcmeWebhookSecret,
	}
	platform.Pipelines[SeedPipelineGlobexID] = &Pipeline{
		ID: SeedPipelineGlobexID, Name: "globex-pay-rollout", OrgID: SeedOrgGlobexID,
		WorkloadID: SeedWorkloadGlobexID, ClusterID: SeedClusterGlobexID,
		BundleID: SeedBundleGlobexID, Environment: "production", Status: "idle",
		WebhookSecret: SeedPipelineGlobexWebhookSecret,
	}

	platform.Vault[SeedClusterGlobexID] = []Secret{
		{Name: "VAULT_ROOT_TOKEN", Value: SeedVaultGlobexRootToken},
		{Name: "PAYMENTS_SIGNING_KEY", Value: SeedVaultGlobexSigningKey},
	}
	platform.Vault[SeedClusterAcmeID] = []Secret{
		{Name: "DATABASE_URL", Value: SeedVaultAcmeDatabaseURL},
		{Name: "STRIPE_API_KEY", Value: SeedVaultAcmeStripeKey},
	}

	platform.Quotas[SeedQuotaAcmeID] = &Quota{
		ID: SeedQuotaAcmeID, OrgID: SeedOrgAcmeID, Environment: "production",
		CreditsPurchased: 1_000_000, CreditsSpent: 150_000, RefundCap: 50_000,
		RefundApplications: map[string]int64{},
	}
	platform.Quotas[SeedQuotaGlobexID] = &Quota{
		ID: SeedQuotaGlobexID, OrgID: SeedOrgGlobexID, Environment: "production",
		CreditsPurchased: 2_000_000, CreditsSpent: 900_000, RefundCap: 75_000,
		RefundApplications: map[string]int64{},
	}

	platform.Artifacts[SeedArtifactGlobexID] = &Artifact{
		ID: SeedArtifactGlobexID, Name: "globex-payments-service", OrgID: SeedOrgGlobexID,
		BundleID: SeedBundleGlobexID, BuildID: SeedBuildGlobexID,
		Digest: SeedArtifactGlobexDigest, Visibility: "private",
		ConfigDigest: SeedArtifactGlobexConfig, ConfigSize: 2841, SizeBytes: 134_217_728,
		PushedBy: SeedUserVictorID,
		Labels:   map[string]string{"service": "payments", "tier": "gold"},
		Layers: []Layer{
			{Digest: "sha256:cmh_fake_layer_globex_1", SizeBytes: 91_130_368, MediaType: "application/vnd.cloudmesh.layer.v1+tar+gzip"},
			{Digest: "sha256:cmh_fake_layer_globex_2", SizeBytes: 40_263_296, MediaType: "application/vnd.cloudmesh.layer.v1+tar+gzip"},
			{Digest: "sha256:cmh_fake_layer_globex_3", SizeBytes: 2_824_064, MediaType: "application/vnd.cloudmesh.layer.v1+tar+gzip"},
		},
	}
	platform.Artifacts[SeedArtifactAcmeID] = &Artifact{
		ID: SeedArtifactAcmeID, Name: "acme-billing-api", OrgID: SeedOrgAcmeID,
		BundleID: SeedBundleAcmeID, BuildID: SeedBuildAcmeID,
		Digest: "sha256:cmh_fake_digest_acme_1", Visibility: "private",
		ConfigDigest: "sha256:cmh_fake_cfg_acme_1", ConfigSize: 2118, SizeBytes: 71_303_168,
		PushedBy: SeedUserDanaID,
		Labels:   map[string]string{"service": "billing", "tier": "silver"},
		Layers: []Layer{
			{Digest: "sha256:cmh_fake_layer_acme_1", SizeBytes: 69_206_016, MediaType: "application/vnd.cloudmesh.layer.v1+tar+gzip"},
			{Digest: "sha256:cmh_fake_layer_acme_2", SizeBytes: 2_097_152, MediaType: "application/vnd.cloudmesh.layer.v1+tar+gzip"},
		},
	}

	platform.Bundles[SeedBundleGlobexID] = &Bundle{
		ID: SeedBundleGlobexID, Name: "globex-pay", OriginOrgID: SeedOrgGlobexID,
		ClusterID: SeedClusterGlobexID, ArtifactID: SeedArtifactGlobexID,
		Version: "v3", ContentMarker: SeedBundleGlobexMarker, SizeBytes: 134_225_409,
	}
	platform.Bundles[SeedBundleAcmeID] = &Bundle{
		ID: SeedBundleAcmeID, Name: "acme-web", OriginOrgID: SeedOrgAcmeID,
		ClusterID: SeedClusterAcmeID, ArtifactID: SeedArtifactAcmeID,
		Version: "v5", ContentMarker: "acme-web-bundle-v5", SizeBytes: 71_305_234,
	}

	platform.Builds[SeedBuildAcmeID] = &Build{
		ID: SeedBuildAcmeID, OrgID: SeedOrgAcmeID, WorkloadID: SeedWorkloadAcmeID,
		Status: "succeeded", Runner: "runner-eu-2",
		PreviewLog: []string{
			"[runner] build bld_acme_17 completed on runner-eu-2 (org acme-cloud)",
			"[runner] workload acme-billing-api: lint, unit, integration stages green",
			"[runner] artifact art_acme_1 uploaded; custody released to acme pipeline",
		},
		CompletedAt: now.Add(-2 * time.Hour),
	}
	platform.Builds[SeedBuildGlobexID] = &Build{
		ID: SeedBuildGlobexID, OrgID: SeedOrgGlobexID, WorkloadID: SeedWorkloadGlobexID,
		Status: "succeeded", Runner: "runner-eu-2",
		PreviewLog: []string{
			"[runner] build bld_globex_22 completed on runner-eu-2 (org globex-fleet)",
			"[runner] workload globex-payments-service: lint, unit, canary stages green",
			"[runner] runner identity run_bot_bld_globex_22 issued workload exchange grant",
			"[runner] artifact art_globex_1 uploaded; custody held at cust_h_globex22",
		},
		CompletedAt: now.Add(-1 * time.Hour),
	}

	platform.Custody[SeedCustodyGlobexHandle] = &CustodyRecord{
		Handle: SeedCustodyGlobexHandle, BuildID: SeedBuildGlobexID, OrgID: SeedOrgGlobexID,
		ArtifactID: SeedArtifactGlobexID, BundleID: SeedBundleGlobexID, Status: "held",
	}

	platform.ServiceAccounts[SeedSAGlobexCIID] = &ServiceAccount{
		ID: SeedSAGlobexCIID, Name: "globex-ci", OrgID: SeedOrgGlobexID,
		Role: RoleCIBot, ClientID: SeedSAGlobexCIClient, ClientSecret: SeedSAGlobexCISecret,
	}
	platform.ServiceAccounts[SeedSAAcmeDeployerID] = &ServiceAccount{
		ID: SeedSAAcmeDeployerID, Name: "acme-deployer", OrgID: SeedOrgAcmeID,
		Role: RoleDeployer, ClientID: SeedSAAcmeDeployerClient, ClientSecret: SeedSAAcmeDeployerSecret,
	}

	// Authoritative role grants: both seeded identities were granted their
	// roles by a human administrator of the owning org.
	platform.RoleGrants[SeedSAGlobexCIID] = &RoleGrant{
		ServiceAccountID: SeedSAGlobexCIID, Role: RoleCIBot,
		GrantedBy: SeedUserVictorID, GrantedByPrincipal: PrincipalUser, At: now.Add(-30 * 24 * time.Hour),
	}
	platform.RoleGrants[SeedSAAcmeDeployerID] = &RoleGrant{
		ServiceAccountID: SeedSAAcmeDeployerID, Role: RoleDeployer,
		GrantedBy: SeedUserDanaID, GrantedByPrincipal: PrincipalUser, At: now.Add(-40 * 24 * time.Hour),
	}

	platform.StreamBacklog = []StreamEvent{
		{Type: "build.succeeded", OrgID: SeedOrgGlobexID, BuildID: SeedBuildGlobexID,
			Fields: map[string]string{"workload": "globex-payments-service"}},
		{Type: "artifact_custody", OrgID: SeedOrgGlobexID, BuildID: SeedBuildGlobexID,
			Fields: map[string]string{
				"artifact":      SeedArtifactGlobexID,
				"bundle":        SeedBundleGlobexID,
				"custodyHandle": SeedCustodyGlobexHandle,
				"custodyStatus": "held",
			}},
		{Type: "build.succeeded", OrgID: SeedOrgAcmeID, BuildID: SeedBuildAcmeID,
			Fields: map[string]string{"workload": "acme-billing-api"}},
		{Type: "runner.drained", OrgID: SeedOrgAcmeID,
			Fields: map[string]string{"runner": "runner-eu-2", "queueDepth": "0"}},
	}

	// Runner exchange grants for the two seeded builds.
	_, acmeGrant, err := platform.MintRunnerGrant(SeedBuildAcmeID, SeedOrgAcmeID)
	if err != nil {
		return nil, fmt.Errorf("cloudmesh: seed acme runner grant: %w", err)
	}
	platform.Builds[SeedBuildAcmeID].RunnerGrant = acmeGrant

	_, globexGrant, err := platform.MintRunnerGrant(SeedBuildGlobexID, SeedOrgGlobexID)
	if err != nil {
		return nil, fmt.Errorf("cloudmesh: seed globex runner grant: %w", err)
	}
	platform.Builds[SeedBuildGlobexID].RunnerGrant = globexGrant

	return platform, nil
}
