"""JSONC：允许 // 与 /* */ 注释的 JSON 配置。"""
from __future__ import annotations


def strip_json_comments(text):
    """Strip JSONC comments without changing quoted strings or token positions."""
    if not isinstance(text, str):
        raise ValueError("配置内容必须为字符串")
    result = []
    position, length = 0, len(text)
    in_string = escaped = False
    while position < length:
        char = text[position]
        if in_string:
            result.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            position += 1
            continue
        if char == '"':
            in_string = True
            result.append(char)
            position += 1
            continue
        if text[position:position + 2] == "//":
            result.extend((" ", " "))
            position += 2
            while position < length and text[position] not in "\r\n":
                result.append(" ")
                position += 1
            continue
        if text[position:position + 2] == "/*":
            result.extend((" ", " "))
            position += 2
            while position < length:
                if text[position:position + 2] == "*/":
                    result.extend((" ", " "))
                    position += 2
                    break
                result.append(text[position] if text[position] in "\r\n" else " ")
                position += 1
            else:
                raise ValueError("配置块注释未闭合")
            continue
        result.append(char)
        position += 1
    if in_string:
        raise ValueError("配置字符串未闭合")
    return "".join(result)

