#!/usr/bin/env bash
# Run from the trusted administration host for a single-replica 1.7.4 release.
# Pause policy edits and review existing policies before opting into migration.
set -euo pipefail
umask 077
if [[ $# -ne 3 ]]; then
    echo "Usage: bash upgrade-1.7.4.sh RELEASE NAMESPACE CHART" >&2
    exit 2
fi
release=$1
ns=$2
chart=$3
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
kube=(kubectl --namespace "$ns")
helm show values "$chart" | grep '^policySnapshot:' >/dev/null || {
    echo "Target chart does not support policy snapshots" >&2
    exit 1
}
for workload in sts/kbs deploy/attestation-service deploy/attestation-service-restful; do
    owner=$("${kube[@]}" get "$workload" -o 'jsonpath={.metadata.annotations.meta\.helm\.sh/release-name}/{.metadata.labels.helm\.sh/chart}/{.spec.replicas}')
    [[ "$owner" == "$release/trustee-1.7.4/1" ]] || {
        echo "Expected a single 1.7.4 replica owned by this release for $workload" >&2
        exit 1
    }
done

# Keep the gRPC and REST stores distinct. Only copy regular Rego files.
mkdir "$tmp"/{kbs,as,asrestful}
"${kube[@]}" exec kbs-0 -c kbs -- cat /opt/confidential-containers/kbs/policy.rego >"$tmp/kbs/policy.rego"
test -s "$tmp/kbs/policy.rego"
dir=/opt/confidential-containers/attestation-service/token/ear/policies/opa
for service in as asrestful; do
    deployment=attestation-service
    if [[ "$service" == asrestful ]]; then deployment+=-restful; fi
    run=("${kube[@]}" exec "deploy/$deployment" -c as --)
    "${run[@]}" sh -ec 'cd "$1"; for f in *.rego; do test -f "$f" && test ! -L "$f" || exit 1; echo "$f"; done' sh "$dir" >"$tmp/list"
    while IFS= read -r file; do
        [[ "$file" =~ ^[a-zA-Z0-9_.-]+\.rego$ && "$file" != ..* ]] || exit 1
        "${run[@]}" cat "$dir/$file" >"$tmp/$service/$file"
        test -s "$tmp/$service/$file"
    done <"$tmp/list"
    test -s "$tmp/$service/default.rego"
done

# Never put Rego contents in Helm values, arguments, or logs. Retain these
# Secrets on failed upgrades so they can be used for recovery.
prefix="trustee-policy-$(date -u +%Y%m%d%H%M%S)-$RANDOM"
for service in kbs as asrestful; do
    "${kube[@]}" create secret generic "$prefix-$service" --from-file="$tmp/$service"
done
args=()
if [[ -n "${HELM_POST_RENDERER:-}" ]]; then
    args+=(--post-renderer "$HELM_POST_RENDERER")
fi
helm upgrade "$release" "$chart" --namespace "$ns" --reuse-values \
    --set-string "policySnapshot=$prefix" --wait --timeout 10m "${args[@]}"
