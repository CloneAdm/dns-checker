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


def verify(path, platform=None, minimum=658):
    platform = sys.platform if platform is None else platform
    if platform not in ALLOWED:
        raise ValueError('Unsupported release test platform: '+platform)
    if type(minimum) is not int or minimum<1:raise ValueError('Minimum test count must be positive')
    return {'platform':platform,**check(path,[],minimum=minimum,minimum_passed=max(0,minimum-len(ALLOWED[platform])),allowed_skips=ALLOWED[platform],details=True)}


def main():
    p=argparse.ArgumentParser();p.add_argument('xml',type=Path);a=p.parse_args()
    try: print(verify(a.xml))
    except (ValueError,OSError,ET.ParseError) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
