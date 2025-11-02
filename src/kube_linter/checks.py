from __future__ import annotations

from typing import Any, Dict, Iterable, List, Tuple


def run_all_checks(doc: Dict[str, Any], file: str, doc_index: int) -> List[Dict[str, Any]]:
    kind = (doc.get("kind") or "?").strip()
    meta = doc.get("metadata") or {}
    name = meta.get("name") or "unnamed"

    podspecs = list(_extract_podspecs(doc))
    findings: List[Dict[str, Any]] = []

    # If no podspecs are found, still try spec for basic checks (rare)
    for (ps_kind, ps_name, spec) in podspecs or [(kind, name, doc.get("spec") or {})]:
        for level, rule, message in _check_images(spec):
            findings.append(_mk(level, rule, message, file, kind=ps_kind, name=ps_name))
        for level, rule, message in _check_resources(spec):
            findings.append(_mk(level, rule, message, file, kind=ps_kind, name=ps_name))
        for level, rule, message in _check_probes(spec):
            findings.append(_mk(level, rule, message, file, kind=ps_kind, name=ps_name))
        for level, rule, message in _check_security(spec):
            findings.append(_mk(level, rule, message, file, kind=ps_kind, name=ps_name))

    return findings


def _mk(level: str, rule: str, message: str, file: str, *, kind: str, name: str) -> Dict[str, Any]:
    return {
        "level": level,  # "error" | "warning"
        "rule": rule,
        "message": message,
        "file": file,
        "kind": kind,
        "name": name,
    }


def _extract_podspecs(doc: Dict[str, Any]) -> Iterable[Tuple[str, str, Dict[str, Any]]]:
    kind = doc.get("kind") or "Unknown"
    meta = doc.get("metadata") or {}
    name = meta.get("name") or "unnamed"
    spec = doc.get("spec") or {}

    def tpl(s: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
        return (kind, name, s)

    if kind in ("Deployment", "StatefulSet", "DaemonSet"):
        tmpl = (spec.get("template") or {}).get("spec") or {}
        yield tpl(tmpl)
    elif kind == "Pod":
        yield tpl(spec)
    elif kind == "Job":
        tmpl = (spec.get("template") or {}).get("spec") or {}
        yield tpl(tmpl)
    elif kind == "CronJob":
        tmpl = (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
        yield tpl(tmpl)
    # else: ignore others


def _each_container(spec: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    for key in ("initContainers", "containers"):
        for c in spec.get(key) or []:
            if isinstance(c, dict):
                yield c


def _check_images(spec: Dict[str, Any]):
    for c in _each_container(spec):
        img = (c.get("image") or "").strip()
        if not img:
            yield ("error", "IMAGE_MISSING", f"Container {c.get('name','?')} has no image set")
            continue
        if ":" not in img:
            yield ("warning", "IMAGE_TAG_MISSING", f"Image '{img}' has no explicit tag")
        elif img.endswith(":latest"):
            yield ("warning", "IMAGE_TAG_LATEST", f"Image '{img}' uses ':latest' tag")


def _check_resources(spec: Dict[str, Any]):
    for c in _each_container(spec):
        rs = c.get("resources") or {}
        req = rs.get("requests") or {}
        lim = rs.get("limits") or {}
        missing = []
        for scope, d in (("requests", req), ("limits", lim)):
            for k in ("cpu", "memory"):
                if k not in d:
                    missing.append(f"{scope}.{k}")
        if missing:
            yield (
                "error",
                "RESOURCES_MISSING",
                f"Container {c.get('name','?')} missing: {', '.join(missing)}",
            )


def _check_probes(spec: Dict[str, Any]):
    for c in _each_container(spec):
        if "livenessProbe" not in c:
            yield ("warning", "LIVENESS_PROBE_MISSING", f"Container {c.get('name','?')} lacks livenessProbe")
        if "readinessProbe" not in c:
            yield ("warning", "READINESS_PROBE_MISSING", f"Container {c.get('name','?')} lacks readinessProbe")


def _check_security(spec: Dict[str, Any]):
    # Pod-level securityContext
    psc = spec.get("securityContext") or {}
    if psc.get("runAsNonRoot") is not True:
        yield ("error", "RUN_AS_NON_ROOT", "Pod securityContext.runAsNonRoot should be true")

    for c in _each_container(spec):
        sc = c.get("securityContext") or {}
        if sc.get("privileged") is True:
            yield ("error", "PRIVILEGED_TRUE", f"Container {c.get('name','?')} sets privileged: true")
        if sc.get("runAsNonRoot") is not True and psc.get("runAsNonRoot") is not True:
            yield (
                "warning",
                "CONTAINER_RUN_AS_NON_ROOT",
                f"Container {c.get('name','?')} should set securityContext.runAsNonRoot: true",
            )