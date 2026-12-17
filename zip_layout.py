"""Validate the physical layout of small public ZIP entries."""
import struct


def entry_limits(infos, central_start, raw_size):
    offsets = sorted(item.header_offset for item in infos)
    if (not offsets or not 0 <= offsets[0] < central_start <= raw_size
            or len(offsets) != len(set(offsets)) or offsets[-1] >= central_start):
        raise ValueError('Некорректные границы записей ZIP')
    return dict(zip(offsets, offsets[1:] + [central_start]))


def payload_end(raw, item, data_start, limit):
    if not 0 <= data_start <= limit <= len(raw) or item.compress_size < 0:
        raise ValueError('Некорректные границы данных ZIP')
    end = data_start + item.compress_size
    if end > limit:
        raise ValueError('Перекрытие записей ZIP')
    if not item.flag_bits & 8:
        return end
    expected = (item.CRC, item.compress_size, item.file_size)
    candidates = []
    # The optional signature is not unambiguous: a CRC can equal its value.
    for start in (end, end + 4):
        if start != end and raw[end:start] != b'PK\x07\x08':
            continue
        if start + 12 <= limit and struct.unpack_from('<III', raw, start) == expected:
            candidates.append(start + 12)
    if len(candidates) != 1:
        raise ValueError('Некорректный или неоднозначный data descriptor ZIP')
    return candidates[0]
