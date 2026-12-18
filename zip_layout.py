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


def archive_limits(raw, infos, central_start, comment):
    """Require a single ordinary ZIP with an exact EOCD and no preamble."""
    limits = entry_limits(infos, central_start, len(raw))
    offset = len(raw) - len(comment) - 22
    if offset < central_start or min(limits) != 0:
        raise ValueError('Посторонние данные перед ZIP или некорректный конец')
    signature, disk, central_disk, disk_count, count, size, start, comment_len = struct.unpack_from('<4s4H2IH', raw, offset)
    if (signature != b'PK\x05\x06' or disk or central_disk
            or disk_count != count or count != len(infos)
            or start != central_start or start + size != offset
            or comment_len != len(comment) or raw[offset+22:] != comment):
        raise ValueError('Некорректный конец центрального каталога ZIP')
    # Check each central record's physical extent and disk identity, not just EOCD.
    cursor=central_start
    for item in infos:
        if cursor+46>offset or raw[cursor:cursor+4]!=b'PK\x01\x02':
            raise ValueError('Некорректная запись центрального каталога ZIP')
        name_len,extra_len,comment_len,disk_start=struct.unpack_from('<4H',raw,cursor+28)
        local_offset=struct.unpack_from('<I',raw,cursor+42)[0]
        end=cursor+46+name_len+extra_len+comment_len
        if end>offset or disk_start!=0 or local_offset!=item.header_offset:
            raise ValueError('Несогласованная запись центрального каталога ZIP')
        cursor=end
    if cursor!=offset:raise ValueError('Посторонние данные центрального каталога ZIP')
    return limits


def complete_payload(raw, item, data_start, limit):
    end = payload_end(raw, item, data_start, limit)
    if end != limit:
        raise ValueError('Посторонние данные между записями ZIP')
    return end


def validate_payload(raw, item, data_start):
    """Read the exact compressed span; bound output and verify length, EOF and CRC."""
    import zipfile
    import zlib
    from cancellation import checkpoint
    checkpoint()
    end=data_start+item.compress_size
    if not 0<=data_start<=end<=len(raw) or not 0<=item.file_size<=100_000_000:
        raise ValueError('Некорректные размеры данных ZIP')
    chunk_size=65536
    total=crc=0

    def consume(block):
        nonlocal total,crc
        checkpoint()
        total+=len(block)
        if total>item.file_size:
            raise ValueError('Размер распакованных данных ZIP превышен')
        crc=zlib.crc32(block,crc)

    if item.compress_type==zipfile.ZIP_STORED:
        if item.file_size!=item.compress_size:raise ValueError('Несогласованные размеры ZIP')
        for offset in range(data_start,end,chunk_size):
            consume(memoryview(raw)[offset:min(end,offset+chunk_size)])
    elif item.compress_type==zipfile.ZIP_DEFLATED:
        decoder=zlib.decompressobj(-15)
        try:
            for offset in range(data_start,end,chunk_size):
                pending=raw[offset:min(end,offset+chunk_size)]
                while pending:
                    if decoder.eof:raise ValueError('Лишние сжатые данные ZIP')
                    block=decoder.decompress(pending,min(chunk_size,item.file_size-total+1))
                    consume(block)
                    if decoder.unused_data:raise ValueError('Лишние сжатые данные ZIP')
                    tail=decoder.unconsumed_tail
                    if not block and len(tail)==len(pending):raise ValueError('Некорректный поток ZIP')
                    pending=tail
            while not decoder.eof:
                block=decoder.decompress(b'',min(chunk_size,item.file_size-total+1))
                if not block:break
                consume(block)
        except zlib.error as exc:
            raise ValueError('Некорректный сжатый поток ZIP') from exc
        if not decoder.eof:raise ValueError('Незавершённый сжатый поток ZIP')
    else:
        raise ValueError('Неподдерживаемое сжатие ZIP')
    checkpoint()
    if total!=item.file_size:raise ValueError('Несогласованный размер распакованных данных ZIP')
    if crc!=item.CRC:raise ValueError('Ошибка CRC ZIP')
