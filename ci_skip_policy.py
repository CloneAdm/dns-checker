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
RELEASE_REQUIRED = (
    'test_mtr_unknown_host_is_an_observation',
    'test_route_process_stdin_is_eof',
    'test_route_page_bounds_labels_and_route_count',
    'test_snapshot_route_interface_remains_distinct',
    'test_inventory_process_decodes_explicit_utf8',
    'test_windows_inventory_command_and_failure',
    'test_linux_valid_tables_are_preserved',
    'test_junit_accepts_text_logs_and_properties',
)


def verify(path, platform=None, minimum=718, *, required=()):
    platform = sys.platform if platform is None else platform
    if platform not in ALLOWED:
        raise ValueError('Unsupported release test platform: '+platform)
    if type(minimum) is not int or minimum<1:raise ValueError('Minimum test count must be positive')
    return {'platform':platform,**check(path,required,minimum=minimum,minimum_passed=max(0,minimum-len(ALLOWED[platform])),allowed_skips=ALLOWED[platform],details=True)}


def main():
    p=argparse.ArgumentParser();p.add_argument('xml',type=Path);a=p.parse_args()
    try: print(verify(a.xml,required=RELEASE_REQUIRED))
    except (ValueError,OSError,ET.ParseError) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
