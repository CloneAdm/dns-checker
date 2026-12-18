import pytest
from ci_require_tests import check
from ci_skip_policy import RELEASE_REQUIRED_IDENTITIES


def report(tmp_path,attributes):
    path=tmp_path/'junit.xml'
    path.write_text('<testsuite '+attributes+'><testcase name="case"/></testsuite>',encoding='utf-8')
    return path


@pytest.mark.parametrize('value',['+0','00',' 0','0_0','٠','1e0','999999'])
def test_junit_rejects_noncanonical_suite_counter(tmp_path,value):
    with pytest.raises(ValueError,match='счётчик'):
        check(report(tmp_path,f'errors="{value}"'),[])


def test_canonical_suite_counters(tmp_path):
    assert check(report(tmp_path,'tests="1" skipped="0" errors="0" failures="0"'),[])==1


def test_new_release_regressions_are_required():
    expected=[["test_v3267","test_json_depth_rejected_before_parser"],["test_v3268","test_release_payload_cancel_during_crc"],["test_v3269","test_collection_passes_exact_expected_size"],["test_v3270","test_central_directory_rejects_invalid_signature"],["test_v3271","test_capture_does_not_poll_leader_while_readers_active"],["test_v3272","test_linux_valid_unicast_direct_route"],["test_v3273","test_macos_missing_gateway_flag_is_not_direct_route"],["test_v3274","test_snapshot_aggregate_address_budget"],["test_v3275","test_snapshot_writer_counts_encoded_bytes"],["test_v3276","test_canonical_suite_counters"]]
    assert all(tuple(pair) in RELEASE_REQUIRED_IDENTITIES for pair in expected)
