
def validate_citations(report):

    reference_heading = re.search(
        r"(?im)^\s*#{1,6}\s*"
        r"(?:Retrieved\s+Source\s+)?References\b.*$",
        report
    )

    if reference_heading:
        report_body = report[:reference_heading.start()]
        reference_text = report[reference_heading.end():]
    else:
        report_body = report
        reference_text = ""

    cited_ids = sorted(set(
        re.findall(r"\[(S\d+)\]", report_body)
    ))

    available_ids = sorted(set(
        re.findall(r"(?m)^\s*\[(S\d+)\]", reference_text)
    ))

    missing_ids = sorted(set(cited_ids) - set(available_ids))

    if not cited_ids:
        status = "NOT_APPLICABLE"
        message = "No source citations found in the report body."
    elif not reference_heading:
        status = "WARNING"
        message = "No References section detected."
    elif missing_ids:
        status = "WARNING"
        message = "Some cited sources are missing from References."
    else:
        status = "PASS"
        message = "All citations have matching reference entries."

    return {
        "status": status,
        "cited_source_ids": cited_ids,
        "available_source_ids": available_ids,
        "missing_source_ids": missing_ids,
        "message": message
    }
