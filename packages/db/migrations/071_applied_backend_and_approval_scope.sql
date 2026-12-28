-- Firewall backend the host's rules were compiled for (nftables, iptables, firewalld, ufw). hosts.firewall_backend can
-- be changed afterwards; an expiry REMOVE must take the rules out of the backend they are really in.
-- NULL: deployed before this migration, unknown.
ALTER TABLE deployment_hosts ADD COLUMN IF NOT EXISTS applied_backend text;

-- When the host's rules were compiled. Inventory changes after it are not in the deployed rules, even when the host
-- finished later. NULL: deployed before this migration (started_at is used instead).
ALTER TABLE deployment_hosts ADD COLUMN IF NOT EXISTS compiled_at timestamptz;

-- The hosts outside the policy set scope that deployments.approval_reason names: what an approver is shown. Approving
-- refuses when other hosts are outside by then. NULL: created before this migration (the reason text is compared).
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS out_of_scope_host_ids uuid[];
