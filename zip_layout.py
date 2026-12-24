"""Validate the physical layout of small public ZIP entries."""
import struct
import zipfile
import zlib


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


def verify_payload(raw, item, start):
    """Check the entire physical payload, not ZipExtFile's declared-length view.

    Input and output chunks are bounded; a misleading size never permits an
    expanded stream beyond the declared limit (checked by the caller).
    """
    end = start + item.compress_size
    if not 0 <= start <= end <= len(raw) or item.file_size < 0:
        raise ValueError('Некорректные границы данных ZIP')
    if item.compress_type == zipfile.ZIP_STORED:
        if item.compress_size != item.file_size:
            raise ValueError('Несогласованный фактический размер ZIP')
        crc = zlib.crc32(memoryview(raw)[start:end])
        if crc != item.CRC:
            raise ValueError('Ошибка CRC ZIP')
        return
    if item.compress_type != zipfile.ZIP_DEFLATED:
        raise ValueError('Неподдерживаемое сжатие ZIP')
    size = crc = 0
    decoder = zlib.decompressobj(-15)
    try:
        for offset in range(start, end, 65536):
            pending = raw[offset:min(offset + 65536, end)]
            while pending:
                if decoder.eof:
                    raise ValueError('Лишние данные после потока ZIP')
                output = decoder.decompress(pending, min(65536, item.file_size - size + 1))
                size += len(output)
                if size > item.file_size:
                    raise ValueError('Несогласованный фактический размер ZIP')
                crc = zlib.crc32(output, crc)
                if decoder.unused_data:
                    raise ValueError('Лишние данные после потока ZIP')
                tail = decoder.unconsumed_tail
                if len(tail) == len(pending) and not output:
                    raise ValueError('Некорректный поток ZIP')
                pending = tail
        # A bounded decoder can retain output even after consuming all input.
        while not decoder.eof:
            output = decoder.decompress(b'', min(65536, item.file_size - size + 1))
            size += len(output)
            if size > item.file_size:
                raise ValueError('Несогласованный фактический размер ZIP')
            crc = zlib.crc32(output, crc)
            if decoder.unused_data:
                raise ValueError('Лишние данные после потока ZIP')
            if not output and not decoder.eof:
                raise ValueError('Незавершённый поток ZIP')
    except zlib.error as exc:
        raise ValueError('Некорректный поток ZIP') from exc
    if size != item.file_size:
        raise ValueError('Несогласованный фактический размер ZIP')
    if crc != item.CRC:
        raise ValueError('Ошибка CRC ZIP')
