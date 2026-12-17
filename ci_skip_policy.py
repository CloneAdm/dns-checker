"""Release gate: all tests must run, except named OS-specific shell tests."""
import argparse
import sys
from pathlib import Path
import xml.etree.ElementTree as ET
from ci_require_tests import check

LINUX_ONLY = {'test_v11.test_router_agent_https_retry'}
BUSYBOX = {'test_v4.LiteTests.test_busybox_list', 'test_v4.LiteTests.test_busybox_mock_nslookup_and_report'}
WINDOWS_ONLY_EXCLUSIONS = {'test_dashboard.test_launcher_uv_and_explicit_python', 'test_dashboard.test_keenetic_help', 'test_v11.test_router_agent_jq'}
ALLOWED = {'linux': set(), 'win32': LINUX_ONLY | BUSYBOX | WINDOWS_ONLY_EXCLUSIONS, 'darwin': LINUX_ONLY | BUSYBOX}


COMMON_REQUIRED = (
    'test_assessment_divergent_ips',
    'test_assessment_missing_resolver_is_inconclusive',
    'test_assessment_same_resolver_conflict_is_inconclusive',
    'test_assessment_matching_resolvers_with_timeout_is_inconclusive',
    'test_assessment_complete_matching_resolvers_is_good',
    'test_snapshot_windows_ctime_api_disagreement',
    'test_snapshot_windows_still_detects_mtime_and_identity_changes',
    'test_groups_complete_observed_cohort_is_same',
    'test_groups_single_uncompared_family_prevents_full_agreement',
    'test_anchor_hash_and_length',
    'test_anchor_stage_no_overwrite',
    'test_atomic_backup_and_db_audit',
    'test_availability_oversize_payload_is_unknown',
    'test_backup_cancel_during_copy',
    'test_backup_rotation',
    'test_backup_rotation_ignores_corrupt_future_file',
    'test_backup_run_propagates_explicit_stop',
    'test_benchmark_live_terminal_focus_and_stop',
    'test_catalog_cancel_does_not_change',
    'test_catalog_local_save_reset',
    'test_confirm_exit_cancel_and_accept',
    'test_database_backup',
    'test_database_readonly_snapshot',
    'test_ddr_http_send_consumes_deadline',
    'test_dns_exchange_cancel_after_response',
    'test_chain_cancel_context',
    'test_pmtu_inherited_stop_before_environment',
    'test_dns_exchange_binding_consumes_deadline',
    'test_dns_exchange_cancel_before_system_discovery',
    'test_export_failure_leaves_no_partial_report',
    'test_favorites_and_recent_local_only',
    'test_heartbeat_explicit_stop_inside_send',
    'test_history_compare_in_tui',
    'test_plain_tui_dispatch',
    'test_manifest_python_sources_compile',
    'test_transport_mixed_observed_legacy_is_inconclusive',
    'test_transport_observed_distinct_protocols_are_comparable',
    'test_transport_comparison_cancel_before_iteration',
    'test_trace_cancel_after_exchange',
    'test_trace_late_response_not_accepted',
    'test_ddr_http_cancel_before_frame_processing',
    'test_ddr_tls_cancel_during_connection',
    'test_dnssec_chain_cancel_after_crypto',
    'test_dnssec_direct_probe_cancel_after_request',
    'test_collector_unsent_cancel_restores_schedule',
    'test_incident_corrupt_state_cannot_transition',
    'test_matrix_interface_context_separates_observations',
    'test_router_import_requires_regular_file',
    'test_route_shared_missing_ttl_remains_partial',
    'test_snapshot_cancel_during_address_validation',
    'test_benchmark_discards_late_sample',
    'test_latency_invalid_numbers_are_not_samples',
    'test_public_zip_python_not_executed',
    'test_profiles_roundtrip_and_validation',
    'test_public_ip_cancel_during_response',
    'test_real_dialog_with_pipe',
    'test_rotate_cancel',
    'test_router_import_cancel_before_file_access',
    'test_scenario_prepares_without_running_and_disables_delivery',
    'test_sse_corrupt_database_row_is_not_success',
    'test_support_pack_atomic_failure',
    'test_support_pack_numeric_and_cancel',
    'test_support_pack_privacy',
    'test_telegram_rate_limit_preserves_retry',
    'test_textual_pilot',
    'test_theme_preserves_existing_default',
    'test_tui_noninteractive_no_scan',
    'test_ui_backend_selection',
    'test_ui_error_visible',
    'test_unexpected_skip_has_priority_over_passed_floor',
    'test_watch_stops_on_cancelled_scan',
    'test_webhook_does_not_read_response_body',
    'test_writable_fsync_for_artifacts',
)
LINUX_REQUIRED = (
    'test_ddr_doq_live',
    'test_ddr_dot_transaction',
    'test_ddr_h2_transaction',
    'test_exact_insecure_delegation',
    'test_exact_nsec3_optout',
    'test_negative_alias_chain[False]',
    'test_negative_alias_chain[True]',
    'test_nsec3_positive_wildcard',
    'test_nsec3_wildcard_nodata',
    'test_nsec_positive_wildcard',
    'test_optout_possible_delegation',
    'test_quic_live[DoQ]',
    'test_quic_live[H3]',
    'test_root_cms_local',
    'test_signed_anchor_stage',
    'test_textual_pilot',
    'test_wildcard_nsec_nodata',
)


def required_names(platform):
    if platform not in ALLOWED:raise ValueError('Unsupported release test platform: '+str(platform))
    return tuple(sorted(set(COMMON_REQUIRED) | (set(LINUX_REQUIRED) if platform=='linux' else set())))


MINIMUM_TESTS=1272


def verify(path, platform=None, minimum=MINIMUM_TESTS, *, require_critical=False):
    platform = sys.platform if platform is None else platform
    if platform not in ALLOWED:
        raise ValueError('Unsupported release test platform: '+platform)
    if type(require_critical) is not bool:raise ValueError('require_critical must be bool')
    required=required_names(platform) if require_critical else []
    return {'platform':platform,**check(path,required,minimum=minimum,minimum_passed=max(0,minimum-len(ALLOWED[platform])),allowed_skips=ALLOWED[platform],details=True)}


def main():
    p=argparse.ArgumentParser();p.add_argument('xml',type=Path);a=p.parse_args()
    try: print(verify(a.xml,require_critical=True))
    except (ValueError,OSError,ET.ParseError) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
