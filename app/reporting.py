import json
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit


def _markdown_text(value):
    """Escape untrusted single-line values before inserting them into Markdown."""
    text = str(value if value is not None else "")
    text = " ".join(text.split())
    for character in (chr(92), chr(96), "*", "_", "{", "}", "[", "]", "<", ">", "(", ")", "#", "+", "-", ".", "!", "|"):
        text = text.replace(character, chr(92) + character)
    return text


def _code_block(value):
    """Use a fence longer than any backtick run in untrusted content."""
    import re
    text = str(value if value is not None else "")
    longest = max((len(run) for run in re.findall(chr(96) + "+", text)), default=0)
    fence = chr(96) * max(3, longest + 1)
    return fence + "text\n" + text + "\n" + fence

_TERMINAL_EVENTS = {
    "complete": {("system", "Assessment completed")},
    "cancelled": {("warning", "Assessment cancelled")},
    "needs_attention": {
        ("warning", "Execution halted"),
        ("warning", "Assessment interrupted"),
        ("warning", "Execution queue rejected"),
    },
}
_TERMINAL_EVENT_TITLES = {
    title for pairs in _TERMINAL_EVENTS.values() for _, title in pairs
}


def _lifecycle_consistency(status, events):
    """Compare terminal assessment state with the latest persisted lifecycle event."""
    if status not in _TERMINAL_EVENTS:
        return None
    lifecycle_events = [
        (event.get("kind"), event.get("title"))
        for event in events
        if event.get("title") in _TERMINAL_EVENT_TITLES
    ]
    if not lifecycle_events or lifecycle_events[-1] not in _TERMINAL_EVENTS[status]:
        return "Stored assessment status does not match the latest terminal lifecycle event."
    return None


def _reference_link(title, url):
    """Render untrusted reference metadata without allowing Markdown link injection."""
    label = _markdown_text(title or "Untitled reference")
    try:
        parsed = urlsplit(str(url or ""))
        valid = (
            parsed.scheme.lower() in {"http", "https"}
            and bool(parsed.hostname)
            and not parsed.username
            and not parsed.password
            and (parsed.port is None or 1 <= parsed.port <= 65535)
            and not any(ord(char) < 32 or char.isspace() for char in str(url or ""))
            and not any(char in str(url or "") for char in "<>\"\\`")
        )
    except ValueError:
        valid = False
    if not valid:
        return label
    destination = quote(str(url), safe=":/?&=#%+;,@!$*-._~")
    return f"[{label}]({destination})"


def build_report(assessment, hosts, findings, events, observations=()):
    research_events = [event for event in events if event["kind"] == "research"]
    lifecycle_issue = _lifecycle_consistency(assessment["status"], events)
    lines = [
        f"# AETHRON Security Assessment — {_markdown_text(assessment['name'])}",
        "",
        f"**Status:** {_markdown_text(assessment['status'])}  ",
        f"**Generated:** {datetime.now(timezone.utc).isoformat()}  ",
        f"**Assessment ID:** `{_markdown_text(assessment['id'])}`",
        "",
    ]
    if lifecycle_issue:
        lines.extend([
            "## Lifecycle consistency",
            "**WARNING:** " + lifecycle_issue,
            "The report reflects the stored records and does not repair or infer a different outcome.",
            "",
        ])
    lines.extend([
        "## Objective",
        _markdown_text(assessment["objective"]),
        "",
        "## Authorized scope",
        _code_block(assessment["scope_text"].strip()),
        "",
        "## Executive summary",
        f"AETHRON recorded {len(hosts)} host observation(s) and {len(findings)} finding(s). "
        "Service observations and retrieved references are not equivalent to confirmed vulnerabilities. "
        "Validate each item independently before treating it as a security finding.",
        "",
        "## Environment observations",
    ])
    if not hosts:
        lines.append("No host observations recorded.")
    for host in hosts:
        lines.append(f"### {_markdown_text(host['address'])} — {_markdown_text(host['state'])}")
        ports = json.loads(host["ports_json"])
        if not ports:
            lines.append("No open TCP services observed.")
        for port in ports:
            lines.append(
                f"- TCP/{_markdown_text(port['port'])} · {_markdown_text(port['service'])} · "
                f"{_markdown_text(port.get('product', ''))} {_markdown_text(port.get('version', ''))}"
            )

    lines.extend(["", "## Immutable service evidence"])
    if not observations:
        lines.append("No immutable service observations are available.")
    for observation in observations:
        lines.append(
            "- Observation `{}` · {} · {}/{} · {} · {} · {} {} · observed at {}".format(
                _markdown_text(observation["id"]), _markdown_text(observation["host"]), _markdown_text(observation["protocol"]).upper(),
                _markdown_text(observation["port"]), _markdown_text(observation["state"]), _markdown_text(observation["service"]),
                _markdown_text(observation.get("product", "")), _markdown_text(observation.get("version", "")), _markdown_text(observation["observed_at"]),
            )
        )

    observation_by_id = {item["id"]: item for item in observations}
    lines.extend(["", "## Findings"])
    if not findings:
        lines.append("No findings have been recorded.")
    status_counts = {}
    for finding in findings:
        status_counts[finding["status"]] = status_counts.get(finding["status"], 0) + 1
    lines.append("**Review status counts:** " + ", ".join(
        "{}: {}".format(_markdown_text(status), count) for status, count in sorted(status_counts.items())
    ))
    for finding in findings:
        source = observation_by_id.get(finding.get("observation_id"))
        if source:
            source_detail = "{} TCP/{} · {} · {} {} · observed {}".format(
                source["host"], source["port"], source["service"], source.get("product", ""),
                source.get("version", ""), source["observed_at"],
            )
        else:
            source_detail = "legacy / unavailable"
        lines.extend([
            "### [{}] {}".format(_markdown_text(finding["severity"]).upper(), _markdown_text(finding["title"])),
            "- Finding ID: `{}`".format(_markdown_text(finding["id"])),
            "- Source observation ID: `{}`".format(_markdown_text(finding.get("observation_id") or "legacy / unavailable")),
            "- Source observation detail: {}".format(_markdown_text(source_detail)),
            "- Host: {}".format(_markdown_text(finding["host"])),
            "- Service: {}".format(_markdown_text(finding["service"])),
            "- Confidence: {}".format(_markdown_text(finding["confidence"])),
            "- Status: {}".format(_markdown_text(finding["status"])),
            "",
            "**Evidence**",
            _code_block(finding["evidence"]),
            "",
            "**Recommended remediation**",
            _markdown_text(finding["remediation"]),
            "",
        ])
    lines.extend([
        "",
        "## Retrieved defensive references",
        "These are search results for analyst review, not verified vulnerabilities or proof that an installed version is affected. Relevance checks apply only to the returned title and first 700 characters of result content. Source categories are conservative URL-pattern hints, not authenticated publisher identities or trust ratings.",
    ])
    if not research_events:
        lines.append("No external research references were retrieved.")
    for event in research_events:
        try:
            detail = json.loads(event["detail"])
        except (TypeError, json.JSONDecodeError):
            detail = {}
        lines.extend(["", f"### {_markdown_text(event['title'])}"])
        lines.append(_markdown_text(detail.get("note", "Unverified reference material.")))
        for reference in detail.get("references", []):
            lines.append(
                f"- {_reference_link(reference.get('title'), reference.get('url'))} "
                f"— verification: {_markdown_text(reference.get('verification_status', 'unverified'))}; "
                f"source category: {_markdown_text(reference.get('source_category', 'legacy_unclassified'))} ({_markdown_text(reference.get('source_host', 'unknown host'))}); "
                f"relevance: {_markdown_text(reference.get('relevance_status', 'legacy_unclassified'))}; "
                f"product match in excerpt: {_markdown_text(reference.get('product_term_match', False))}; "
                f"service match in excerpt: {_markdown_text(reference.get('service_term_match', False))}; "
                f"version in returned excerpt: {_markdown_text(reference.get('exact_version_in_returned_excerpt', reference.get('exact_version_mentioned', False)))}."
            )

    lines.extend(["", "## Activity record"])
    for event in events:
        if event["kind"] == "research":
            continue
        lines.append(f"- `{_markdown_text(event['at'])}` **{_markdown_text(event['kind'])}** — {_markdown_text(event['title'])}: {_markdown_text(event['detail'])}")
    lines.extend([
        "",
        "---",
        "Generated by AETHRON. Assessment results are limited to the supplied scope and evidence collected during this run.",
    ])
    return "\n".join(lines)
*-._~")
    return f"[{label}]({destination})"


def build_report(assessment, hosts, findings, events, observations=()):
    research_events = [event for event in events if event["kind"] == "research"]
    lifecycle_issue = _lifecycle_consistency(assessment["status"], events)
    lines = [
        f"# AETHRON Security Assessment — {_markdown_text(assessment['name'])}",
        "",
        f"**Status:** {_markdown_text(assessment['status'])}  ",
        f"**Generated:** {datetime.now(timezone.utc).isoformat()}  ",
        f"**Assessment ID:** `{assessment['id']}`",
        "",
    ]
    if lifecycle_issue:
        lines.extend([
            "## Lifecycle consistency",
            "**WARNING:** " + lifecycle_issue,
            "The report reflects the stored records and does not repair or infer a different outcome.",
            "",
        ])
    lines.extend([
        "## Objective",
        _markdown_text(assessment["objective"]),
        "",
        "## Authorized scope",
        _code_block(assessment["scope_text"].strip()),
        "",
        "## Executive summary",
        f"AETHRON recorded {len(hosts)} host observation(s) and {len(findings)} finding(s). "
        "Service observations and retrieved references are not equivalent to confirmed vulnerabilities. "
        "Validate each item independently before treating it as a security finding.",
        "",
        "## Environment observations",
    ])
    if not hosts:
        lines.append("No host observations recorded.")
    for host in hosts:
        lines.append(f"### {_markdown_text(host['address'])} — {_markdown_text(host['state'])}")
        ports = json.loads(host["ports_json"])
        if not ports:
            lines.append("No open TCP services observed.")
        for port in ports:
            lines.append(
                f"- TCP/{port['port']} · {port['service']} · "
                f"{port.get('product', '')} {port.get('version', '')}"
            )

    lines.extend(["", "## Immutable service evidence"])
    if not observations:
        lines.append("No immutable service observations are available.")
    for observation in observations:
        lines.append(
            "- Observation `{}` · {} · {}/{} · {} · {} · {} {} · observed at {}".format(
                observation["id"], observation["host"], observation["protocol"].upper(),
                observation["port"], observation["state"], observation["service"],
                observation.get("product", ""), observation.get("version", ""), observation["observed_at"],
            )
        )

    observation_by_id = {item["id"]: item for item in observations}
    lines.extend(["", "## Findings"])
    if not findings:
        lines.append("No findings have been recorded.")
    status_counts = {}
    for finding in findings:
        status_counts[finding["status"]] = status_counts.get(finding["status"], 0) + 1
    lines.append("**Review status counts:** " + ", ".join(
        "{}: {}".format(status, count) for status, count in sorted(status_counts.items())
    ))
    for finding in findings:
        source = observation_by_id.get(finding.get("observation_id"))
        if source:
            source_detail = "{} TCP/{} · {} · {} {} · observed {}".format(
                source["host"], source["port"], source["service"], source.get("product", ""),
                source.get("version", ""), source["observed_at"],
            )
        else:
            source_detail = "legacy / unavailable"
        lines.extend([
            "### [{}] {}".format(finding["severity"].upper(), finding["title"]),
            "- Finding ID: `{}`".format(finding["id"]),
            "- Source observation ID: `{}`".format(finding.get("observation_id") or "legacy / unavailable"),
            "- Source observation detail: {}".format(source_detail),
            "- Host: {}".format(finding["host"]),
            "- Service: {}".format(finding["service"]),
            "- Confidence: {}".format(finding["confidence"]),
            "- Status: {}".format(finding["status"]),
            "",
            "**Evidence**",
            _code_block(finding["evidence"]),
            "",
            "**Recommended remediation**",
            _markdown_text(finding["remediation"]),
            "",
        ])
    lines.extend([
        "",
        "## Retrieved defensive references",
        "These are search results for analyst review, not verified vulnerabilities or proof that an installed version is affected. Relevance checks apply only to the returned title and first 700 characters of result content. Source categories are conservative URL-pattern hints, not authenticated publisher identities or trust ratings.",
    ])
    if not research_events:
        lines.append("No external research references were retrieved.")
    for event in research_events:
        try:
            detail = json.loads(event["detail"])
        except (TypeError, json.JSONDecodeError):
            detail = {}
        lines.extend(["", f"### {_markdown_text(event['title'])}"])
        lines.append(_markdown_text(detail.get("note", "Unverified reference material.")))
        for reference in detail.get("references", []):
            lines.append(
                f"- {_reference_link(reference.get('title'), reference.get('url'))} "
                f"— verification: {reference.get('verification_status', 'unverified')}; "
                f"source category: {reference.get('source_category', 'legacy_unclassified')} ({reference.get('source_host', 'unknown host')}); "
                f"relevance: {reference.get('relevance_status', 'legacy_unclassified')}; "
                f"product match in excerpt: {reference.get('product_term_match', False)}; "
                f"service match in excerpt: {reference.get('service_term_match', False)}; "
                f"version in returned excerpt: {reference.get('exact_version_in_returned_excerpt', reference.get('exact_version_mentioned', False))}."
            )

    lines.extend(["", "## Activity record"])
    for event in events:
        if event["kind"] == "research":
            continue
        lines.append(f"- `{_markdown_text(event['at'])}` **{_markdown_text(event['kind'])}** — {_markdown_text(event['title'])}: {_markdown_text(event['detail'])}")
    lines.extend([
        "",
        "---",
        "Generated by AETHRON. Assessment results are limited to the supplied scope and evidence collected during this run.",
    ])
    return "\n".join(lines)
