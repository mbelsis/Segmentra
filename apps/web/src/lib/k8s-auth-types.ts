/** Kubernetes cluster login types offered in the cluster forms (stored as k8s_clusters.auth_type). */
export const K8S_AUTH_TYPES: Array<{ value: string; label: string }> = [
  { value: 'kubeconfig', label: 'Kubeconfig' },
  { value: 'service_account', label: 'Service Account token' },
  { value: 'token', label: 'Bearer token' },
  { value: 'eks', label: 'Amazon EKS (AWS access key)' },
  { value: 'gke', label: 'Google GKE (service account key)' },
  { value: 'aks', label: 'Azure AKS (service principal)' },
];
