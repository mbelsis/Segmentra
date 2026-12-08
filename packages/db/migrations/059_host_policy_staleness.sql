-- Out-of-date policies (services/policy-staleness.ts): per host, whether compiling the version it runs with today's
-- inventory still gives the ruleset that was deployed. 'outdated' means a redeployment would change the host's rules
-- (tag / VLAN membership, addresses, interfaces or the management VLAN changed since the deployment, or the compiler
-- was upgraded). 'error' means the version no longer compiles for the host.
CREATE TABLE IF NOT EXISTS host_policy_staleness (
  host_id uuid PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
  deployment_id uuid NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  status text NOT NULL CHECK (status IN ('current', 'outdated', 'error')),
  applied_hash text,
  expected_hash text,
  message text,
  checked_at timestamptz NOT NULL DEFAULT now(),
  outdated_since timestamptz
);
CREATE INDEX IF NOT EXISTS host_policy_staleness_outdated_idx ON host_policy_staleness (status) WHERE status <> 'current';
