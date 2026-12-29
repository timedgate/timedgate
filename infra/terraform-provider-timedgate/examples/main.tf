terraform {
  required_providers {
    timedgate = {
      source  = "timedgate.com/timedgate/timedgate"
      version = "~> 1.3.0"
    }
  }
}

provider "timedgate" {
  # Reads TG_API_KEY ("tg_live_...") and TG_API_URL from environment by default
}

resource "timedgate_connector_pool" "eks_prod" {
  name                = "eks-us-east-prod"
  preferred_relay     = "us-east-1"
  vault_provider      = "ssh_ephemeral_ca"
  vault_secret_prefix = "timedgate/"
  allowed_cidrs       = ["10.20.0.0/16"]
}

resource "timedgate_target" "prod_ssh_bastion" {
  pool_id            = timedgate_connector_pool.eks_prod.id
  name               = "prod-k8s-worker-01"
  environment        = "production"
  protocol           = "ssh"
  host               = "10.20.4.15"
  port               = 22
  secret_ref         = "ssh-ca://ephemeral/ubuntu"
  clipboard_policy   = "paste_in_only"
  max_ttl_sec        = 3600
  auto_kill_critical = true
}

resource "timedgate_target" "prod_rds_analytics" {
  pool_id          = timedgate_connector_pool.eks_prod.id
  name             = "prod-rds-postgres-replica"
  environment      = "production"
  protocol         = "postgres"
  host             = "10.20.8.40"
  port             = 5432
  secret_ref       = "aws-sm://us-east-1/timedgate/prod-rds-readonly"
  db_read_only     = true
  max_ttl_sec      = 7200
}

resource "timedgate_vendor_group" "data_contractors" {
  name        = "External Analytics Consultants"
  description = "Read-only SQL & audited SSH maintenance contractors"
}

resource "timedgate_access_policy" "prod_quorum_policy" {
  name                 = "Prod 2-of-N Quorum + Jira Gate"
  vendor_group_id      = timedgate_vendor_group.data_contractors.id
  target_env_filter    = "production"
  ticket_required      = true
  verify_ticket_api    = true
  required_approvals   = 2
  pagerduty_breakglass = true
  max_duration_sec     = 3600
  clipboard_policy     = "paste_in_only"
}
