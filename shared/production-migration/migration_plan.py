"""Read-only production replacement planner. No SCM/network/key mutations.

Evidence says what was observed; a synthetic or missing qualification never
becomes a production GO. Native execution remains a separate confirmed step.
"""
from __future__ import annotations
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path

CLIENT_LEGACY = frozenset({'KermariaVpnService', 'KermariaVpnPolicy', 'KermariaVpnTrayManager',
                           'KermariaVpnTunnel', 'KermariaVpnUpdater'})
SERVER_LEGACY = frozenset({'KermariaVpnControlApiCandidate', 'KermariaVpnControlApiProdStandby',
    'KermariaVpnCrlCandidate', 'KermariaVpnQuicL3Active', 'KermariaVpnNativeGateway',
    'KermariaVpnNativeGatewayCandidate', 'KermariaVpnGatewayBeta'})
PROTECTED = frozenset({'RemoteAccess', 'SstpSvc', 'W3SVC', 'HTTP', 'WAS', 'IISADMIN'})
REQUIRED = ('inventory', 'backup_restore', 'clone_native_lifecycle', 'identity_cng_crl',
            'approved_data_policy', 'tls_native_e2e', 'windows_l3_e2e', 'rollback_data_compatibility', 'out_of_band_access', 'legacy_msi_retirement')


def service_mapping(edition: str, inventory: list[dict], mapping: list[dict]) -> list[dict]:
    allow = CLIENT_LEGACY if edition == 'client' else SERVER_LEGACY
    observed = {item['name']: item for item in inventory}
    if len(observed) != len(inventory):
        raise ValueError('duplicate service inventory')
    seen = set()
    for row in mapping:
        old = row['old_service']
        if old in PROTECTED or 'softether' in old.casefold() or old not in allow:
            raise ValueError('non-Kermaria/protected service cannot be migrated')
        if old in seen or old not in observed:
            raise ValueError('mapping is duplicate or not inventoried')
        seen.add(old)
        if row.get('retire_when') != 'successor_healthy_and_rollback_verified':
            raise ValueError('legacy retirement must follow verified successor and rollback')
        if not observed[old].get('commandLineSha256') or not observed[old].get('executable'):
            raise ValueError('exact legacy binary/command inventory required')
        successor = row['successor_service']
        if edition == 'client' and successor not in CLIENT_LEGACY:
            raise ValueError('unknown client service contract')
        if edition == 'server' and successor not in {'KermariaVpnServerEngine', 'KermariaVpnServerManagement', 'KermariaVpnServerCrl'}:
            raise ValueError('unknown server service contract')
    if not mapping:
        raise ValueError('empty replacement mapping')
    return mapping


def port_coexistence(report: dict) -> dict:
    """Never suggests stopping HTTP.sys/RRAS/IIS or silently using 8443."""
    blockers = []
    if report.get('strategy') != 'dedicated_ip':
        blockers.append('dedicated-IP design required; frontend/alternate port not approved or qualified')
    try:
        ip = ipaddress.ip_address(report.get('address', ''))
        if ip.version != 4 or ip.is_unspecified or ip.is_loopback or ip.is_multicast:
            raise ValueError()
    except ValueError:
        blockers.append('explicit assigned dedicated IPv4 missing')
    if report.get('port') != 443:
        blockers.append('TCP443 required; alternate port has no user acceptance')
    for field in ('assigned_on_clone', 'httpsys_excludes_dedicated_ip_on_clone',
                  'exclusive_tls443_bind_on_clone', 'sstp_rras_unchanged_on_clone', 'san_cng_matches_ip_or_name'):
        if report.get(field) is not True:
            blockers.append(field + ' unverified')
    if report.get('evidence_scope') != 'native_isolated_clone' or not valid_hash(report.get('evidence_sha256')):
        blockers.append('native clone evidence and independent hash missing')
    return {'status': 'NO_GO' if blockers else 'GREEN', 'blockers': blockers,
            'productionNetworkChangesPerformed': False, 'protectedServicesMayBeStopped': False}



def port_9443_coexistence(report: dict) -> dict:
    blockers = []
    if report.get('port') != 9443 or report.get('fallback_allowed') is not False:
        blockers.append('explicit TCP9443 without fallback required')
    for field in ('listener_inventory_9443', 'assigned_address_verified', 'protected_443_unchanged',
                  'protected_services_unchanged', 'management_port_distinct', 'native_9443_qualification'):
        if report.get(field) is not True:
            blockers.append(field + ' unverified')
    if report.get('evidence_scope') != 'native_isolated_clone' or not valid_hash(report.get('evidence_sha256')):
        blockers.append('native clone evidence and independent hash missing')
    return {'status': 'NO_GO' if blockers else 'GREEN', 'blockers': blockers,
            'productionNetworkChangesPerformed': False, 'protectedServicesMayBeStopped': False}

def valid_hash(value):
    return isinstance(value, str) and len(value) == 64 and all(ch in '0123456789abcdefABCDEF' for ch in value)


def qualify(evidence: dict, name: str) -> dict:
    item = evidence.get(name, {})
    status = item.get('status')
    if status == 'BLOCKED_EXTERNAL':
        return {'gate': name, 'status': 'BLOCKED_EXTERNAL', 'reason': item.get('reason', 'external authorization absent')}
    if status != 'GREEN' or item.get('scope') not in ('native_isolated_clone', 'production_readonly') or not valid_hash(item.get('sha256')):
        return {'gate': name, 'status': 'NO_GO', 'reason': 'missing native/verified evidence; fixtures are not production qualification'}
    if name in ('clone_native_lifecycle', 'tls_native_e2e', 'windows_l3_e2e', 'rollback_data_compatibility', 'legacy_msi_retirement', 'new_family_isolation') and item.get('scope') != 'native_isolated_clone':
        return {'gate': name, 'status': 'NO_GO', 'reason': 'isolated native clone required'}
    return {'gate': name, 'status': 'GREEN'}


def evaluate(plan: dict) -> dict:
    fresh = plan.get('schema') == 'kermaria-production-postcleanup-plan-v2'
    if plan.get('schema') not in ('kermaria-production-migration-v1', 'kermaria-production-postcleanup-plan-v2') or plan.get('edition') not in ('client', 'server'):
        raise ValueError('production migration schema/edition invalid')
    if plan.get('version') != '1.0.0' or plan.get('delivery_target') != 'PRODUCTION':
        raise ValueError('explicit production edition version contract required')
    if fresh:
        snapshot = plan.get('post_cleanup', {})
        if snapshot.get('inventory_complete') is not True or snapshot.get('services') != [] or snapshot.get('preserved_state_unchanged') is not True:
            raise ValueError('complete post-cleanup inventory and preserved state required')
        residual = snapshot.get('residual_msi_072', {})
        if residual.get('detection_only') is not True or residual.get('new_family_isolated') is not True or not valid_hash(residual.get('provenance_sha256')):
            raise ValueError('residual MSI detection, isolation and provenance required')
        mapping = []
    else:
        mapping = service_mapping(plan['edition'], plan['services'], plan['mapping'])
    gates = REQUIRED + (('post_cleanup_inventory', 'preserved_state', 'new_family_isolation', 'msi_provenance') if fresh else ())
    matrix = [qualify(plan.get('evidence', {}), name) for name in gates]
    source = plan.get('source', {})
    source_ok = source.get('clean') is True and isinstance(source.get('commit'), str) and len(source['commit']) == 40 and all(c in '0123456789abcdef' for c in source['commit'])
    matrix.append({'gate': 'clean_source', 'status': 'GREEN' if source_ok else 'NO_GO'})
    coexistence = None
    if plan['edition'] == 'server':
        coexistence = (port_9443_coexistence if fresh else port_coexistence)(plan.get('port_coexistence', {}))
        matrix.append({'gate': 'tcp9443_coexistence' if fresh else 'tcp443_coexistence', 'status': coexistence['status'], 'reasons': coexistence['blockers']})
    confirmation = plan.get('cutover_confirmation', {})
    # This function never produces confirmation; it checks a separately supplied
    # operator receipt bound to this exact target, package and preflight snapshot.
    confirmed = (confirmation.get('confirmed_by_user') is True and confirmation.get('target') == plan.get('target')
        and confirmation.get('package_sha256') == plan.get('package_sha256') and valid_hash(plan.get('package_sha256'))
        and valid_hash(confirmation.get('receipt_sha256')))
    matrix.append({'gate': 'explicit_cutover_confirmation', 'status': 'GREEN' if confirmed else 'NO_GO'})
    return {'schema': 'kermaria-production-go-matrix-v1', 'target': plan.get('target'), 'edition': plan['edition'],
        'version': plan['version'], 'status': 'GREEN' if all(item['status'] == 'GREEN' for item in matrix) else 'NO_GO',
        'matrix': matrix, 'portCoexistence': coexistence, 'mapping': mapping,
        'executionPerformed': False, 'privateKeyExportAllowed': False, 'protectedStateRollbackAllowed': False,
        'retireLegacyBeforeSuccessAllowed': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plan', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    raw = args.plan.read_bytes()
    if len(raw) > 1048576:
        raise ValueError('plan too large')
    report = evaluate(json.loads(raw.decode('utf-8-sig')))
    report['inputSha256'] = hashlib.sha256(raw).hexdigest()
    args.output.write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps({'target': report['target'], 'status': report['status'], 'executionPerformed': False}))


if __name__ == '__main__':
    main()
