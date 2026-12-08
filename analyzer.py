"""محرّك مراجعة دفاعي محلي من SMART TIME."""

from __future__ import annotations

import ipaddress

import json

import re

from urllib.parse import urlsplit

_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+\Z", re.ASCII)

_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

_CSP_TOKEN = re.compile(r"[a-z][a-z0-9-]*\Z", re.ASCII)

def _json(text):
    def distinct(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("JSON فيه مفاتيح مكررة.")
            result[key] = value
        return result
    try:
        result = json.loads(text, object_pairs_hook=distinct)
    except (json.JSONDecodeError, RecursionError):
        raise ValueError("JSON غير صالح.") from None
    if not isinstance(result, dict):
        raise ValueError("المطلوب كائن JSON.")
    return result

def _parse(text):
    """Read a single response as saved text, or headers in a JSON envelope."""
    headers = {}
    context = {}

    def add(name, value):
        if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
            raise ValueError("اسم ترويسة HTTP غير صالح.")
        if not isinstance(value, str) or _CTRL.search(value):
            raise ValueError("قيمة ترويسة HTTP غير صالحة.")
        headers.setdefault(name.lower(), []).append(value.strip(" \t"))

    if text.lstrip().startswith(("{", "[")):
        obj = _json(text)
        raw = obj.get("headers", obj)
        if "headers" in obj:
            context = {key: val for key, val in obj.items() if key != "headers"}
        if not isinstance(raw, dict):
            raise ValueError("الحقل headers لازم يكون كائن JSON.")
        for name, values in raw.items():
            if not isinstance(values, list):
                values = [values]
            for value in values:
                add(name, value)
        return headers, context

    lines = text.lstrip("\r\n").split("\n")
    if lines and re.fullmatch(r"HTTP/\d+(?:\.\d+)?[ \t]+[1-5]\d\d(?:[ \t]+[^\r\n]*)?\r?", lines[0]):
        lines = lines[1:]
    for line in lines:
        if line.endswith("\r"):
            line = line[:-1]
        if not line:
            break
        name, sep, value = line.partition(":")
        if not sep:
            raise ValueError("كل سطر لازم يكون ترويسة بصيغة Name: value.")
        add(name, value)
    if not headers and not text.strip():
        raise ValueError("المدخل فارغ؛ استخدم {} لعينة بلا ترويسات.")
    return headers, context

def _add(out, severity, message, fix=None):
    finding = {"severity": severity, "message": message}
    if fix:
        finding["fix"] = fix
    out.append(finding)

def _result(title, out, **details):
    return {"summary": f"{title}: {len(out)} ملاحظة في العينة.", "findings": out, "details": details}

def _csp_policies(headers):
    for header in headers.get("content-security-policy", []):
        for policy in header.split(","):
            directives = {}
            repeated = False
            for piece in policy.split(";"):
                parts = piece.strip().split()
                if not parts:
                    continue
                key = parts[0].lower()
                if _CSP_TOKEN.fullmatch(key):
                    if key in directives:
                        repeated = True
                    directives.setdefault(key, parts[1:])
            if directives:
                yield directives, repeated

def _framing(headers, _):
    out = []
    names = []
    for csp, _dup in _csp_policies(headers):
        if "frame-ancestors" not in csp:
            continue
        values = {v.lower() for v in csp["frame-ancestors"]}
        if values == {"'none'"}:
            names.append("deny")
        elif values == {"'self'"}:
            names.append("same-origin")
        elif not values or values == {"*"} or values.intersection({"http:", "https:", "*"}):
            names.append("review")
        else:
            names.append("restricted")
    xfo = [v.upper() for v in headers.get("x-frame-options", [])]
    if xfo and (len(xfo) != 1 or xfo[0] not in ("DENY", "SAMEORIGIN")):
        _add(out, "low", "ترويسة X-Frame-Options غير صالحة أو مكررة؛ لا تعتمد عليها.")
    if not any(x != "review" for x in names) and xfo not in (["DENY"], ["SAMEORIGIN"]):
        _add(out, "medium", "لم تظهر قاعدة موثوقة تمنع التضمين غير المطلوب في هذه العينة.",
             "حدد frame-ancestors في سياسة CSP المفروضة حسب احتياج الصفحة.")
    elif names and "review" in names and not any(x != "review" for x in names):
        _add(out, "medium", "قاعدة frame-ancestors واسعة أو غير واضحة؛ قد تأخذ الأولوية على X-Frame-Options.")
    elif ("deny" in names and xfo == ["SAMEORIGIN"]) or ("same-origin" in names and xfo == ["DENY"]):
        _add(out, "low", "إعداد CSP وX-Frame-Options قد يعطيان أحكاماً مختلفة حسب المتصفح.")
    return _result("حماية التضمين", out, frame_ancestor_policies=len(names), explicit_xfo=xfo in (["DENY"], ["SAMEORIGIN"]))

def audit(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 1_000_000:
        raise ValueError("أدخل عينة نصية لا تتجاوز مليون محرف.")
    return _framing(*_parse(text))
