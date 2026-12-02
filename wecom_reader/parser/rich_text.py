def _fields(blob):
    """Bounded protobuf wire parsing; no evaluation of message content."""
    if len(blob) > 4 * 1024 * 1024:
        raise ValueError('message too large to decode as text')
    def varint(pos):
        value = 0
        for shift in range(0, 70, 7):
            if pos >= len(blob):
                raise ValueError('truncated varint')
            byte = blob[pos]; pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value, pos
        raise ValueError('oversized varint')
    pos = 0
    while pos < len(blob):
        tag, pos = varint(pos)
        number, wire = tag >> 3, tag & 7
        if not number:
            raise ValueError('invalid protobuf tag')
        if wire == 0:
            value, pos = varint(pos)
        elif wire == 2:
            length, pos = varint(pos)
            end = pos + length
            if end > len(blob):
                raise ValueError('truncated length-delimited field')
            value = blob[pos:end]; pos = end
        elif wire in (1, 5):
            end = pos + (8 if wire == 1 else 4)
            if end > len(blob):
                raise ValueError('truncated fixed field')
            value = blob[pos:end]; pos = end
        else:
            raise ValueError('unsupported protobuf wire type')
        yield number, wire, value


def decode_text(blob):
    """Decode known RichMessage plain-text elements, preserving short/UTF-8 text.

    Return None for unsupported/mixed rich content; preview is separate and must
    not be mistaken for the full original body.
    """
    try:
        texts = []
        for number, wire, item in _fields(blob):
            if number != 1:
                continue
            if wire != 2:
                return None
            kind, text_message = 0, None
            for field, typ, value in _fields(item):
                if field == 1 and typ == 0:
                    kind = value
                elif field == 2 and typ == 2:
                    text_message = value
            if kind != 0 or text_message is None:
                return None
            parts = [value.decode('utf-8') for field, typ, value in _fields(text_message)
                     if field == 1 and typ == 2]
            if not parts:
                return None
            texts.append(parts[-1])
        return ''.join(texts) if texts else None
    except (ValueError, UnicodeDecodeError):
        return None
