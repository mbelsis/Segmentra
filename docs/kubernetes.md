# Kubernetes Microsegmentation

## Overview

Segmentra's Kubernetes module generates **Kubernetes NetworkPolicy** manifests from approved Segmentra policy versions. You register clusters, generate a NetworkPolicy (Ingress only) for a namespace, and apply it either from Segmentra (with stored cluster credentials) or yourself with **kubectl** or your CI/CD pipeline.

With credentials stored, Segmentra talks to the Kubernetes API to **apply** a generated NetworkPolicy, **check** it for drift and **remove** it. It does not discover workloads (they are registered by hand) and does not read anything else from the cluster.

## Capabilities

- **Cluster registry** — register several clusters, each with its CNI plugin (kindnet, Calico, Cilium, Antrea, Weave, kube-router, other) and default namespace.
- **Stored credentials** — a kubeconfig with an inline token or client certificate, a service-account/bearer token plus the API server CA, or a **cloud login** for managed clusters (see below). They are encrypted like the SSH and LDAP secrets, never shown again, and managed per cluster or in **Admin → Kubernetes Credentials**. **Test connection** checks them. API server addresses in the link-local/cloud-metadata range are refused.
- **Cloud logins (implemented, not yet tested against real clouds)** — **Amazon EKS** (AWS access key, secret key and optional session token; Segmentra mints the same token as `aws eks get-token`), **Google GKE** (service-account JSON key, exchanged for an access token) and **Azure AKS** (Entra ID service principal). Nothing is executed: no AWS CLI, `gke-gcloud-auth-plugin` or `kubelogin` is needed, and kubeconfigs that rely on those exec plugins are still rejected. You also supply the cluster's API endpoint and CA certificate. See [Not tested yet](#not-tested-yet).
- **NetworkPolicy generation** — **Generate NetworkPolicy** translates the inbound ALLOW rules of an approved or deployed policy version into an Ingress-only `networking.k8s.io/v1` manifest. Sources become `ipBlock` peers (CIDR, HOST, VLAN and the hosts of a TAG; multiple CIDRs and `any` are supported). FORWARD, ICMP and outbound rules are skipped with a warning; an inbound DENY is subtracted from the later ALLOW rules it overlaps, or generation is refused when that cannot be expressed exactly (see [NetworkPolicy Translation Rules](#networkpolicy-translation-rules)). A source that resolves to nothing is never widened to `0.0.0.0/0`.
- **Label-based sources** — register workloads with their pod labels and map them to Segmentra tags. A rule whose source is such a tag allows those pods by `namespaceSelector` + `podSelector`, which works on every CNI. A TAG can mix host IPs and labelled workloads.
- **Apply, Dry run, Check and Remove from Segmentra** — server-side apply creates or updates the policy; **Dry run** validates it first; **Check** compares the live policy with Segmentra's manifest (in sync, drifted, missing); **Remove** deletes it. Status, last error and drift state are tracked per manifest, and every action is audited.
- **Safety guards** — Segmentra only touches policies carrying the `app.kubernetes.io/managed-by: segmentra` label and refuses to overwrite or delete a same-named policy it did not create. It refuses to apply an older manifest over a newer one, and apply asks for confirmation showing the generation warnings.
- **Admin-only operations** — operators generate and apply Segmentra-managed policies in ordinary namespaces. Only admins may generate or apply into `kube-system`, `kube-public`, `kube-node-lease` and the namespaces listed in `SEGMENTRA_K8S_PROTECTED_NAMESPACES` (`403 protected_namespace_requires_admin`), generate or apply a namespace-wide deny (`allowDenyAll`, or a manifest with empty ingress: `403 deny_all_requires_admin`), `overwrite` a policy Segmentra does not manage (`403 overwrite_requires_admin`), and replace an applied policy with a manifest generated from a **different policy set** (`403 different_policy_set_requires_admin`; applying a newer version of the same policy set stays an operator action). Creating, changing and deleting cluster records and their credentials also needs a signed-in session: an API token gets `403 session_required` (generate, apply, check, remove and all reads work with a token).
- **Credentials and a new address** — changing a cluster's API server URL, or turning TLS verification off, needs the credentials (token, service account, cloud login or kubeconfig) in the same request (`400 credentials_required_for_new_destination`), so stored credentials are never sent to a new server.
- **Manual route** — you can still copy the `kubectl apply` command or download the JSON and apply it with your own pipeline.

## Limitations

- **Cilium ignores `ipBlock` for in-cluster traffic.** IP-based sources only match clients outside the cluster there, so a policy built only from CIDR/HOST/VLAN sources blocks all in-cluster clients. Segmentra warns when the cluster CNI is Cilium or unknown; use tags mapped to labelled workloads for in-cluster clients. Calico and kindnet match `ipBlock` for pods.
- **Ingress only, allow-only.** A NetworkPolicy has no DENY: inbound DENY rules are only subtracted from later ALLOWs (or refuse generation), and ICMP and FORWARD rules are skipped.
- **A policy denies everything else inbound.** Once applied, only traffic allowed by the policy reaches the pods in that namespace. Review the warnings and use Dry run first.
- **Enforcement depends on the CNI.** A cluster without a NetworkPolicy-capable CNI (for example plain kubenet) accepts the policy but does not enforce it.
- **Credential limits.** A kubeconfig must carry inline credentials: file paths, exec plugins, auth providers and proxies are rejected (use a cloud login or a token instead). Static tokens expire and must be replaced before then; cloud logins mint a fresh short-lived token on every call. The API server must be reachable from the Segmentra API (inside the container in the Docker deployment) over HTTPS.
- **Not tracked:** policies applied outside Segmentra stay `Generated`; deleting a cluster record does not remove policies already on the cluster.
- **Tested only on kind**, plus unit tests for the cloud token minting; see [Not tested yet](#not-tested-yet).

---

## How It Works

### Linux Host Deployment vs. Kubernetes

| | Linux Hosts | Kubernetes |
|---|---|---|
| **Connection** | SSH to each host | Kubernetes API over HTTPS with stored credentials (optional: you can also apply manifests yourself) |
| **Policy format** | nftables/iptables rules or native firewalld/UFW artifacts | NetworkPolicy JSON manifest |
| **Enforcement** | netfilter in the Linux kernel | CNI plugin (Calico, Cilium, Weave, etc.) |
| **Targeting** | Host IPs, tags, VLANs | All pods in the chosen namespace (`podSelector: {}`); sources become `ipBlock` CIDRs |
| **Executor** | `packages/executor` (Ansible/SSH) | Segmentra's Kubernetes client (`apps/api/src/services/k8s-client.ts`), or kubectl/CI/CD |
| **Ansible playbook** | Used for deployment | **Not used** |

### Flow

```
┌──────────────────────────────────────┐
│  Segmentra API                        │
│                                       │
│  1. Take approved policy version      │
│  2. Translate rules → NetworkPolicy   │
│     manifest (JSON, Ingress only,     │
│     labelled managed-by=segmentra)    │
│  3. Store manifest + warnings         │
└──────┬─────────────────────┬─────────┘
       │ Apply / Check /     │ Copy / Download
       │ Remove (HTTPS, with │
       │ stored credentials) ▼
       │            ┌─────────────────────┐
       │            │ kubectl / CI/CD     │
       │            │ applies the JSON    │
       │            └──────────┬──────────┘
       ▼                       ▼
┌──────────────────────────────────────┐
│  Kubernetes API Server                │
│  → CNI Plugin enforces policies      │
└──────────────────────────────────────┘
```

### Key Point: CNI Plugin Required

Kubernetes NetworkPolicy resources are only enforced if the cluster's CNI plugin supports them. The default `kubenet` CNI does **not** enforce NetworkPolicy. You need one of:

- **Calico** (most common)
- **Cilium** (eBPF-based)
- **Weave Net**
- **Antrea**
- **Kube-router**

Segmentra generates the NetworkPolicy resources; the CNI plugin enforces them once you apply them.

---

## Concepts

### Clusters

A cluster record describes a Kubernetes cluster. Each cluster has:

- **Name** and optional **Description**
- **API Server URL**, e.g. `https://k8s-api.example.com:6443`. With a kubeconfig the URL inside the kubeconfig is used and stored here: a different URL without a new kubeconfig is refused (`400 api_server_url_from_kubeconfig`), and when the stored URL or TLS setting no longer matches the kubeconfig it is corrected on the next use and audited (`K8S_CLUSTER_CONNECTION_SYNC`)
- **Auth Type**: `kubeconfig`, `service_account`, `token`, or a cloud login: `eks`, `gke`, `aks`
- **CNI Plugin**: `unknown` (default), `calico`, `cilium`, `kindnet`, `antrea`, `weave`, `kube-router` or `other`. It decides which warnings Segmentra shows when generating a NetworkPolicy (see below)
- **Default Namespace**, e.g. `default`

### Cluster credentials

To apply, check and remove policies from Segmentra, store credentials on the cluster (admin; in the UI when registering the cluster, with **Add / Replace credentials** on the Kubernetes page, or in **Admin → Kubernetes Credentials**, which lists every cluster next to the SSH credentials with Add, Replace, Remove and Test):

- **Kubeconfig** (auth type `kubeconfig`): the current context is used. It must carry **inline** credentials: a `token`, or `client-certificate-data` + `client-key-data` (and normally `certificate-authority-data`). Kubeconfigs that reference files (`certificate-authority`, `client-certificate`, `client-key`, `tokenFile`), `exec` credential plugins, `auth-provider` plugins or `proxy-url` are rejected, because the API server must not read files or run programs
- **Cloud logins** for managed clusters (auth types `eks`, `gke`, `aks`; implemented but **not yet tested against real cloud accounts**, see *Not tested yet* below). The cluster's **API server URL** and **CA certificate** are entered as for a token, and Segmentra mints a short-lived token on every call, in-process (no AWS CLI, gcloud, `gke-gcloud-auth-plugin` or `kubelogin`, nothing is executed). The stored secret is a JSON object:
  - `eks`: `{ clusterName, region, accessKeyId, secretAccessKey, sessionToken? }`. The token is a SigV4-presigned STS `GetCallerIdentity` URL signing the cluster name (the same token as `aws eks get-token`). The IAM identity must be mapped to a Kubernetes user with NetworkPolicy permissions (EKS access entry or `aws-auth`)
  - `gke`: the service-account JSON key file as downloaded from Google Cloud (`client_email`, `private_key`, ...). Segmentra signs a JWT and exchanges it at `oauth2.googleapis.com` for an access token with the `cloud-platform` scope. The service account needs a role such as Kubernetes Engine Developer
  - `aks`: `{ tenantId, clientId, clientSecret }` of a Microsoft Entra ID service principal, exchanged at `login.microsoftonline.com` for a token for the AKS server application. It needs an Azure Kubernetes Service RBAC role (or Kubernetes RBAC) that allows NetworkPolicies. The UI has separate fields for these; the API takes the JSON as `credentials`
  - The token endpoints are fixed, never taken from the stored credentials. For GKE and AKS the Segmentra API needs outbound HTTPS to those two hosts. EKS needs no outbound call from Segmentra: the token is only signed locally, and the EKS API server validates it against AWS STS
- **Bearer token** (auth types `service_account` and `token`): the token plus, usually, the API server **CA certificate** (PEM). Without a CA, Segmentra verifies the API server against the system trust store

Credentials and the CA are encrypted with AES-256-GCM in `secret_store` (types `K8S_CREDENTIALS` and `TLS_CA_CERT`), exactly like SSH and LDAP secrets, and use the same key (`SEGMENTRA_KEK_B64`). They are write-only: the API only reports `has_credentials` / `has_ca_cert`, and they are decrypted in memory for the duration of a call. Certificate verification can be disabled per cluster (`tlsSkipVerify`); this is insecure and should only be used for tests. A kubeconfig with `insecure-skip-tls-verify: true` disables it too; the cluster list shows both as *not verified* (`effective_tls_skip_verify`), and cluster create/update audit events record the old and new URL, auth type and both TLS flags. **Test connection** reports a non-JSON answer only as its HTTP status and reason and stores no response body. API server addresses in the link-local range (including cloud metadata) are refused, unless `SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS=true`. The API server must be reachable from where the Segmentra API runs (for the Docker deployment, from inside the `segmentra-app` container).

Minimal RBAC for the account (use a dedicated service account):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: segmentra-networkpolicies }
rules:
  - apiGroups: ["networking.k8s.io"]
    resources: ["networkpolicies"]
    verbs: ["get", "list", "create", "update", "patch", "delete"]
```

Bind it with a `ClusterRoleBinding` (or a `RoleBinding` per namespace to limit Segmentra to some namespaces). A read-only account (`get`, `list`) can use **Test connection** and **Check** but not **Apply** or **Remove**. Generate a token with `kubectl create token <service-account> -n <namespace> --duration=<lifetime>`; tokens expire, so replace the stored one before then.

### ipBlock and the CNI

Segmentra expresses CIDR, HOST and VLAN sources, and the IP addresses of TAG sources, as `ipBlock` peers. NetworkPolicy leaves it to the CNI whether `ipBlock` matches traffic from inside the cluster, and the CNIs differ:

| CNI | `ipBlock` for in-cluster pod traffic |
|---|---|
| Calico, kindnet | Matched (verified by `npm run test:integration:k8s`) |
| **Cilium** | **Not matched.** Pod and node traffic is identified by Cilium identities, so `ipBlock` only matches clients outside the cluster. A default-deny policy built only from `ipBlock` peers therefore blocks all in-cluster clients |

When the cluster's CNI is `cilium` (or still `unknown`), generating a NetworkPolicy adds a warning for every rule whose sources became `ipBlock` peers. Set the CNI on the cluster so the warning is accurate.

For in-cluster clients use **workload tags**: register the workload (`POST /api/k8s/clusters/:id/workloads` with its pod labels), map it to a Segmentra tag, and use that TAG as the rule source. The tag's workloads become `namespaceSelector` (by `kubernetes.io/metadata.name`) plus `podSelector` (the workload's labels) peers, which work on every CNI. A TAG can combine host IPs (`ipBlock`) and labelled workloads (selectors) in the same rule. A workload without labels is skipped with a warning, because an empty `podSelector` would match every pod in the namespace.

### Workloads

The `k8s_workloads` table can hold workloads (namespace, kind, name, labels, pod IPs, service ClusterIP and ports), and the **Workloads** tab lists them with a namespace filter. Segmentra has no workload discovery: the **sync** endpoint returns `501 not_implemented`. In the UI, **+ Add workload** on the Workloads tab registers a workload (namespace, kind, name and at least one pod label) and the **+ tag** selector maps it to a Segmentra tag. Register workloads with `POST /api/k8s/clusters/:id/workloads` (re-posting the same namespace, kind and name updates its labels).

### Workload-to-Tag Mapping

`POST /api/k8s/workloads/:workloadId/map-tag` links a workload to a Segmentra tag (`k8s_workload_tags`, source `manual`). In the UI it is the **+ tag** selector on each workload row (the **×** on a tag chip unmaps it). When a rule uses that TAG as its source, the mapped workloads of the target cluster become selector peers in the generated NetworkPolicy (see *ipBlock and the CNI*).

### Network Policies

Segmentra translates the rules of an approved (or deployed) policy version into one NetworkPolicy manifest:

**Segmentra rule:**
```
Direction: IN, Action: ALLOW, Protocol: TCP, Ports: 5432
Source Type: CIDR, Source Value: 10.0.1.0/24
```

**Generated K8s NetworkPolicy:**
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: segmentra-db-policy
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Ingress
  ingress:
    - from:
        - ipBlock:
            cidr: 10.0.1.0/24
      ports:
        - port: 5432
          protocol: TCP
```

Only `Ingress` is listed in `policyTypes`, matching Segmentra's model (inbound default deny, outbound default allow). Listing `Egress` would make Kubernetes deny all outbound traffic that is not listed, DNS included.

The manifest is stored as JSONB in `k8s_network_policies` with status `GENERATED` and a SHA-256 hash of the manifest.

---

## Usage Workflow

### Step 1: Register a Cluster (admin)

Go to **Kubernetes** in the sidebar and click **+ Add Cluster**. Fill in **Cluster Name**, **Auth Type**, **CNI Plugin** and **Default Namespace**. To let Segmentra apply policies, also paste the **kubeconfig** (the API server URL is taken from it) or the **bearer token** with the **API server URL** and **CA certificate**, then click **Register Cluster**. Use **Test connection** on the cluster to verify the credentials and read access to NetworkPolicies. Without credentials you can still generate manifests and apply them yourself.

### Step 2: Create and Approve a Policy

Use the normal Segmentra policy workflow:
1. Create a **Policy Set** (scope TAG, VLAN or HOST_LIST; the scope does not matter for Kubernetes export)
2. Create a **Policy Version** with rules
3. Submit for approval → Approve

### Step 3: Generate the NetworkPolicy (operator or admin)

Select the cluster, open the **Network Policies** tab and click **Generate NetworkPolicy**. Choose the **Policy Version** (approved or deployed versions only), the **Namespace** and the **NetworkPolicy Name**. Rules that NetworkPolicy cannot express are skipped and listed as warnings (see the translation table below).

### Step 4: Apply the NetworkPolicy

Each generated manifest in the **Network Policies** tab shows its status (`Generated`, `Applied`, `Apply failed`, `Removed`, `Superseded`), whether it is in sync on the cluster, and these actions:

- **Apply** / **Re-apply** (operator, admin; needs stored credentials): asks for confirmation (listing the generation warnings), then creates or updates the policy with server-side apply. If a policy with the same name exists that Segmentra did not create (no `app.kubernetes.io/managed-by: segmentra` label), Apply refuses and offers an explicit overwrite
- **Dry run**: asks the API server to validate the manifest without changing anything
- **Check**: compares the live policy with Segmentra's manifest and reports `In sync`, `Drifted` (edited on the cluster; Apply again to repair) or `Not present`
- **Remove**: deletes the policy from the cluster, only if it carries the managed-by label, belongs to this manifest (Segmentra stamps the applying record's id on the live policy) and is still the same object (the delete carries a UID precondition). Only the newest, applied manifest of a name can be removed: an older (`Superseded`) or never-applied one is refused with `409`, so it cannot delete its replacement. A `FAILED` record can be removed when the live policy carries its record id (for example an apply whose response was lost); the delete also carries a resourceVersion precondition, so a policy changed in between is not deleted
- **View**, **Copy kubectl**, **Download**: show the JSON, copy a ready-to-run `kubectl apply` command or download the manifest, to apply it yourself

Apply checks again that the source policy version is still `APPROVED` or `DEPLOYED`: a manifest generated earlier from a version that has since been archived or withdrawn is refused (`409 version_not_approved`); generate a new one from a current version.

Generating the same name again creates a newer manifest; once it is applied, older manifests of that name are marked `Superseded` and cannot be applied (that would revert the policy). A failed apply is recorded with the Kubernetes error (for example `forbidden`, or a namespace that does not exist). After an apply error Segmentra reads the policy back: if it carries this record's annotation and spec, the record becomes `Applied` (`reconciled: true`). Apply and remove of one cluster/namespace/name are serialised; a concurrent request waits up to two minutes and then gets `409 busy`. Every apply, check failure and removal is written to the audit log, as are workload create/update/delete and tag mapping (`K8S_WORKLOAD_CREATE`, `K8S_WORKLOAD_UPDATE`, `K8S_WORKLOAD_DELETE`, `K8S_WORKLOAD_TAG_MAP`, `K8S_WORKLOAD_TAG_UNMAP`).

> **Warning:** a NetworkPolicy denies all other inbound traffic to every pod in the namespace as soon as it is applied. Review the warnings, run a **Dry run**, and on **Cilium** read *ipBlock and the CNI* above: IP-based sources do not match in-cluster pods there, so use tags mapped to labelled workloads.

Without stored credentials, apply the manifest yourself:
```bash
# Option A: Paste the copied kubectl command
cat <<'EOF' | kubectl apply -f -
{ ... manifest JSON ... }
EOF

# Option B: Apply the downloaded file
kubectl apply -f segmentra-db-policy.json
```
Policies applied outside Segmentra stay `Generated`; Segmentra only tracks what it applied itself (Check works for any manifest whose policy exists on the cluster).

---

## NetworkPolicy Translation Rules

| Segmentra Rule | K8s NetworkPolicy |
|---------------|-------------------|
| Direction `IN` or `BOTH` + Action `ALLOW` | `ingress` rule with `from` `ipBlock` peers |
| Direction `OUT` + Action `ALLOW` (and the outbound half of `BOTH`) | **Not emitted** (outbound is allowed by default; warning) |
| Direction `FORWARD` | **Skipped** (no NetworkPolicy equivalent; warning) |
| Action `DENY` (direction `IN` / `BOTH`) | **Not emitted** itself (NetworkPolicy is allow-only; warning), but subtracted from every later `ALLOW` it overlaps, see below |
| Action `DENY` (direction `OUT`) | **Skipped** (egress is not restricted; warning) |
| TAG source limited to the same project | A namespace has no project. An `ALLOW` is **skipped** (warning), never widened to the whole tag. A `DENY` is kept and applied to **every host with the tag** (warning), so later ALLOW rules stay narrowed; it can end in `422 deny_not_expressible` |
| Source Type `CIDR` | `ipBlock.cidr` (single IPs become `/32` or `/128`; a comma-separated list gives one peer each; `any` or `*` becomes `0.0.0.0/0` and `::/0`) |
| Source Type `HOST` | `ipBlock` for the host's management IP |
| Source Type `TAG` | `ipBlock` for the management IP of every enabled host with the tag, plus a `namespaceSelector` + `podSelector` peer for every workload of the cluster mapped to the tag |
| Source Type `VLAN` | `ipBlock` for the VLAN subnet (or member hosts' IPs if the VLAN has no subnet) |
| A source that resolves to no addresses | **Skipped** (warning), never widened to `0.0.0.0/0` |
| No rule survives | Generation is refused (`422 no_ingress_rules`, listing why each rule was skipped), because the result would deny all ingress to every pod in the namespace. Send `allowDenyAll: true` to generate that deny-all policy on purpose |
| Protocol `tcp` / `udp` / `sctp` | `ports[].protocol: TCP / UDP / SCTP` |
| Ports `80,443` or ranges `8000-8100` | One `ports[]` entry each (ranges use `endPort`) |
| Protocol `icmp` | **Skipped** (not supported by NetworkPolicy; warning) |
| Protocol `any` without ports | No `ports` (all ports and protocols) |

The policy always selects all pods in the namespace (`podSelector: {}`).

### Important: K8s NetworkPolicy Is Allow-List

Kubernetes NetworkPolicy works differently from nftables/iptables:
- If **no** NetworkPolicy selects a pod, all traffic is allowed (open by default)
- If **any** NetworkPolicy selects a pod for a direction, only traffic matching a rule is allowed in that direction
- There is **no explicit DENY** rule; you deny by omission

The presence of a NetworkPolicy with ALLOW ingress rules implicitly denies all other inbound traffic to the selected pods. NetworkPolicy rules are also an unordered union, while Segmentra rules are first-match: a `DENY 10.1.0.0/16 tcp/22` before an `ALLOW any tcp/22` must keep blocking 10.1.0.0/16. Segmentra therefore subtracts every inbound DENY from the later ALLOW rules it overlaps:

- The DENY covers the ALLOW's protocol and ports (exactly or more) and its CIDR lies inside an ALLOW `ipBlock`: the CIDR is added to that block's `except` (only to blocks of the same address family).
- The DENY covers the ALLOW's protocol and ports and its CIDR contains the whole ALLOW `ipBlock`: that peer is dropped (warning); an ALLOW left without peers is not emitted.
- Anything else that overlaps cannot be expressed and **generation is refused** with `422 deny_not_expressible`, naming the rule pair: a DENY on only part of the ALLOW's ports or protocols (for example `DENY tcp/22` before `ALLOW tcp/1-1024`; split the ALLOW rule), a DENY whose TAG source maps to Kubernetes workloads, or an ALLOW with label-selected workloads after a DENY of a CIDR (pods cannot be excluded from a label selector by address).

A DENY after the ALLOW, or one that does not overlap it, changes nothing.

---

## Testing

To try this yourself, [the Kubernetes lab](lab.md#the-kubernetes-lab) builds a `kind` cluster with sample pods and a policy from Segmentra with one command: `python3 scripts/demo-lab.py up --lab k8s`. `npm run test:lab:k8s` runs it from start to finish on a disposable Segmentra. `npm run test:integration:k8s` is the deeper test, including Cilium.

## Not tested yet

These are implemented or should work, but have not been verified:

- **Amazon EKS, Google GKE and Azure AKS clusters.** The cloud logins are checked offline (SigV4 against AWS's documented example signature, JWT signature verification, a mock token endpoint, and the full path against a kind API server, which correctly answers 401 to the foreign token), but **never against a real AWS, Google or Azure account**. On those services the network-policy feature must also be enabled (AWS VPC CNI network policy agent, GKE Dataplane V2 or Calico, AKS network policy)
- **OpenShift and Rancher**
- **Antrea, Weave Net and kube-router** (only kindnet, Calico and Cilium were tested)
- **IPv6-only and dual-stack clusters**
- **Windows nodes**

## Not supported yet

- **Egress rules** (egress is never restricted)
- **Vendor policy types**: `CiliumNetworkPolicy`, Calico `GlobalNetworkPolicy` and `AdminNetworkPolicy`
- **Selecting a subset of pods**: each policy covers the whole namespace (`podSelector: {}`)
- **Discovering workloads from the cluster** (register them by hand)
- **Other exec-plugin and OIDC logins** (kubeconfigs that run a program or read a token file), API servers reachable only through a proxy, and plain `http` endpoints

---

## Multi-Cluster

Several clusters can be registered. Workloads and generated NetworkPolicies are stored per cluster (`cluster_id`), and the UI shows a cluster list for switching between them.

---

## API Endpoints

All endpoints require authentication.

### Clusters
- `GET /api/k8s/clusters`: list clusters (all roles)
- `GET /api/k8s/clusters/:id`: cluster with workload counts per kind and namespace (all roles)
- `POST /api/k8s/clusters`: add a cluster (admin). Body: `{ name, apiServerUrl?, authType? (`kubeconfig`, `service_account`, `token`, `eks`, `gke`, `aks`), cni?, description?, credentials?, caCert?, tlsSkipVerify?, defaultNamespace?, enabled? }`. `credentials` (kubeconfig or token) and `caCert` (PEM) are write-only and stored encrypted; `apiServerUrl` is optional with a kubeconfig. Responses include `has_credentials` / `has_ca_cert`, never the secrets
- `PUT /api/k8s/clusters/:id`: update a cluster (admin). Omitting `credentials` / `caCert` keeps the stored ones, `null` removes them
- `POST /api/k8s/clusters/:id/test-connection`: reads the API server version and checks that NetworkPolicies can be listed; stores the result in `last_sync_status` (operator, admin). Also works on a disabled cluster, so it can be tested before it is enabled. For an answer other than 401, 403 or 404 only the HTTP status code is reported, not the remote text
- `DELETE /api/k8s/clusters/:id`: remove the cluster record, its workloads, generated policies and stored credentials. Policies already applied stay on the cluster (remove them first) (admin)
- `POST /api/k8s/clusters/:id/sync`: not implemented; returns `501 not_implemented` and does not contact the cluster (operator, admin)

### Workloads
- `GET /api/k8s/clusters/:id/workloads`: list workloads, filter by `namespace` and `kind` (all roles)
- `POST /api/k8s/clusters/:id/workloads`: register or update a workload. Body: `{ namespace, name, kind?, labels?, podIps? }` (operator, admin)
- `POST /api/k8s/workloads/:workloadId/map-tag`: map a workload to a Segmentra tag. Body: `{ tagId }` (operator, admin)
- `DELETE /api/k8s/workloads/:workloadId/tags/:tagId`: unmap a tag (operator, admin)
- `DELETE /api/k8s/workloads/:workloadId`: remove a workload record; the cluster is not touched (operator, admin)

### Network Policies
- `GET /api/k8s/clusters/:id/network-policies`: list generated NetworkPolicies (all roles)
- `POST /api/k8s/clusters/:id/deploy-policy`: generate and store a NetworkPolicy from an APPROVED or DEPLOYED policy version (`409 policy_version_not_approved` otherwise). Body: `{ policyVersionId, namespace, policyName, allowDenyAll? }`; `namespace` must be a DNS-1123 label (at most 63 characters) and `policyName` a DNS-1123 subdomain (at most 253), otherwise `400`. Returns `{ networkPolicy, warnings }`; `422 no_ingress_rules` when no rule can be translated (unless `allowDenyAll: true`), `422 deny_not_expressible` when an earlier DENY cannot be subtracted exactly (see [NetworkPolicy Translation Rules](#networkpolicy-translation-rules)). Despite the name, this only generates and stores the manifest; use `apply` to put it on the cluster (operator, admin)
- `POST /api/k8s/clusters/:id/network-policies/:npId/apply`: create or update the policy on the cluster. Body: `{ dryRun?, overwrite? }`. `409 not_managed_by_segmentra` if a same-named policy without the managed-by label exists (unless `overwrite`), `409 superseded` for an older manifest, `409 version_not_approved` when the source version is no longer approved/deployed, `403 different_policy_set_requires_admin` when a non-admin applies a manifest over an applied policy of the same namespace and name that came from another policy set, `409 no_credentials`, `404 namespace_not_found`, `502` for Kubernetes errors such as `forbidden` (the row becomes `FAILED` with `last_error`) (operator, admin)
- `POST /api/k8s/clusters/:id/network-policies/:npId/check`: compare with the live policy; returns `state` `IN_SYNC`, `DRIFTED` or `MISSING` (operator, admin). The comparison applies the API server's defaulting first (omitted empty `ingress` / `from` / `ports` / `except` lists, `protocol: TCP` on ports), so a deny-all policy with an empty `ingress` list is `IN_SYNC`
- `POST /api/k8s/clusters/:id/network-policies/:npId/remove`: delete the policy from the cluster (only if managed-by Segmentra, applied from this record and unchanged since it was read); also a `FAILED` record whose live policy carries its record id); `409 superseded` / `409 not_applied` / `409 owned_by_other_record` / `409 busy`; `alreadyAbsent` when it was gone (operator, admin)

---

## Database Tables (migrations 015, 033, 034, 035, 050)

### `k8s_clusters`
| Column | Type | Description |
|--------|------|-------------|
| `id` | uuid PK | Cluster identifier |
| `name` | text | Display name |
| `description` | text | Optional description |
| `api_server_url` | text | K8s API endpoint |
| `auth_type` | text | `kubeconfig`, `service_account`, `token`, `eks`, `gke` or `aks` |
| `cni` | text | CNI plugin (migration 033), default `unknown`; drives the `ipBlock` warning |
| `credentials_secret_id` | uuid FK → secret_store | Encrypted kubeconfig or bearer token (`K8S_CREDENTIALS`) |
| `ca_cert_secret_id` | uuid FK → secret_store | Encrypted API server CA certificate (`TLS_CA_CERT`) |
| `tls_skip_verify` | boolean | Disable API server certificate verification (migration 034) |
| `kubeconfig_tls_skip_verify` | boolean | The stored kubeconfig disables verification itself (migration 050); the list returns `effective_tls_skip_verify` = either flag |
| `default_namespace` | text | Default namespace |
| `last_sync_at` | timestamptz | Last connection test |
| `last_sync_status` | text | Result of the last connection test |
| `enabled` | boolean | Whether the cluster is active |
| `created_by`, `created_at`, `updated_at` | | Bookkeeping |

### `k8s_workloads`
| Column | Type | Description |
|--------|------|-------------|
| `id` | uuid PK | Workload identifier |
| `cluster_id` | uuid FK → k8s_clusters | Parent cluster |
| `namespace` | text | K8s namespace |
| `kind` | text | e.g. Pod, Deployment, StatefulSet, DaemonSet, Service |
| `name` | text | Resource name |
| `labels` | jsonb | K8s labels (key-value pairs) |
| `pod_ips` | text[] | Pod IP addresses |
| `service_cluster_ip` | text | Service ClusterIP |
| `service_ports` | jsonb | Service port definitions |
| `status`, `last_seen_at`, `created_at` | | Bookkeeping |

### `k8s_workload_tags`
| Column | Type | Description |
|--------|------|-------------|
| `workload_id` | uuid FK → k8s_workloads | Workload |
| `tag_id` | uuid FK → tags | Segmentra tag |
| `source` | text | `label_sync` (default) or `manual` (set by `map-tag`) |

### `k8s_network_policies`
| Column | Type | Description |
|--------|------|-------------|
| `id` | uuid PK | Policy identifier |
| `cluster_id` | uuid FK → k8s_clusters | Target cluster |
| `policy_version_id` | uuid FK → policy_versions | Source Segmentra policy version |
| `namespace` | text | Target namespace |
| `policy_name` | text | K8s resource name |
| `manifest` | jsonb | Full NetworkPolicy JSON |
| `status` | text | `GENERATED`, `APPLIED`, `FAILED`, `REMOVED` or `SUPERSEDED` (column default `PENDING`) |
| `deployed_hash` | text | SHA-256 of the manifest |
| `deployed_at` | timestamptz | Time the manifest was generated |
| `warnings` | jsonb | Generation warnings (migration 035) |
| `applied_at`, `applied_by` | | When and by whom it was last applied (migration 034) |
| `last_error` | text | Kubernetes error of a failed apply |
| `live_state`, `live_checked_at` | | Result and time of the last apply/check: `IN_SYNC`, `DRIFTED`, `MISSING` |

Migration 015 also adds `policy_sets.scope_k8s_cluster_id` and `policy_sets.scope_k8s_namespace`; the API does not use them (policy set scopes are TAG, VLAN and HOST_LIST).
