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


# Critical regressions must be present, not merely replaced by unrelated tests.
RELEASE_REQUIRED_IDENTITIES = (
    ('test_v3238','test_mtr_unknown_host_is_an_observation'),
    ('test_v3239','test_route_process_stdin_is_eof'),
    ('test_v3240','test_route_page_bounds_labels_and_route_count'),
    ('test_v3241','test_snapshot_route_interface_remains_distinct'),
    ('test_v3242','test_inventory_process_decodes_explicit_utf8'),
    ('test_v3243','test_windows_inventory_command_and_failure'),
    ('test_v3244','test_linux_valid_tables_are_preserved'),
    ('test_v3245','test_junit_accepts_text_logs_and_properties'),
    ('test_v4.AdvancedTests','test_udp_truncation_tcp_fallback_real'),
    ('test_v3249','test_paired_listeners_real_loopback'),
    ('test_v3267','test_json_depth_rejected_before_parser'),
    ('test_v3268','test_release_payload_cancel_during_crc'),
    ('test_v3269','test_collection_passes_exact_expected_size'),
    ('test_v3270','test_central_directory_rejects_invalid_signature'),
    ('test_v3271','test_capture_does_not_poll_leader_while_readers_active'),
    ('test_v3272','test_linux_valid_unicast_direct_route'),
    ('test_v3273','test_macos_missing_gateway_flag_is_not_direct_route'),
    ('test_v3274','test_snapshot_aggregate_address_budget'),
    ('test_v3275','test_snapshot_writer_counts_encoded_bytes'),
    ('test_v3276','test_canonical_suite_counters'),
)
RELEASE_REQUIRED = tuple(name for _,name in RELEASE_REQUIRED_IDENTITIES)


def verify(path, platform=None, minimum=934, *, required=(), required_cases=()):
    platform = sys.platform if platform is None else platform
    if platform not in ALLOWED:
        raise ValueError('Unsupported release test platform: '+platform)
    if type(minimum) is not int or minimum<1:raise ValueError('Minimum test count must be positive')
    return {'platform':platform,**check(path,required,minimum=minimum,minimum_passed=max(0,minimum-len(ALLOWED[platform])),allowed_skips=ALLOWED[platform],details=True,required_cases=required_cases)}


def main():
    p=argparse.ArgumentParser();p.add_argument('xml',type=Path);a=p.parse_args()
    try: print(verify(a.xml,required=RELEASE_REQUIRED,required_cases=RELEASE_REQUIRED_IDENTITIES))
    except (ValueError,OSError,ET.ParseError) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
