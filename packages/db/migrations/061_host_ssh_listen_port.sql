-- hosts.ssh_port is the port Segmentra dials. For a host reached through a port forward (NAT gateway or bastion:
-- gw:2222 -> host:22) that is not the port sshd listens on, and the management SSH baseline rule must open the
-- latter. NULL (the default) means "the same as ssh_port".
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS ssh_listen_port integer;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'hosts_ssh_listen_port_range') THEN
    ALTER TABLE hosts ADD CONSTRAINT hosts_ssh_listen_port_range CHECK (ssh_listen_port IS NULL OR ssh_listen_port BETWEEN 1 AND 65535);
  END IF;
END $$;
