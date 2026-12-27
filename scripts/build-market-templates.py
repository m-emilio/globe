#!/usr/bin/env python3
"""Build FederalKey market audit-report .docx templates from the existing HIPAA shell."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
SHELL = Path(__file__).resolve().parent / "market-template-shell.docx"
OUT_DIR = ROOT / "public" / "market-reports"

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def t(text: str) -> str:
    return escape(text, {"'": "&apos;", '"': "&quot;"})


def p_style(style: str, text: str) -> str:
    return (
        f'<w:p><w:pPr><w:pStyle w:val="{style}"/></w:pPr>'
        f"<w:r><w:t>{t(text)}</w:t></w:r></w:p>"
    )


def p_plain(text: str) -> str:
    return f"<w:p><w:r><w:t>{t(text)}</w:t></w:r></w:p>"


def p_response(label: str, value: str, extra_ppr: str = "") -> str:
    return (
        f'<w:p><w:pPr><w:pStyle w:val="Response"/>{extra_ppr}</w:pPr>'
        f'<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">{t(label)}   </w:t></w:r>'
        f"<w:r><w:t>{t(value)}</w:t></w:r></w:p>"
    )


def cell(width: int, fill: str, inner: str) -> str:
    return (
        f'<w:tc><w:tcPr><w:tcW w:type="dxa" w:w="{width}"/>'
        f'<w:vAlign w:val="center"/><w:shd w:fill="{fill}"/></w:tcPr>{inner}</w:tc>'
    )


def header_cell(width: int, text: str) -> str:
    inner = (
        '<w:p><w:pPr><w:pStyle w:val="Tableentry"/></w:pPr>'
        f'<w:r><w:rPr><w:b/><w:color w:val="FFFFFF"/></w:rPr><w:t>{t(text)}</w:t></w:r></w:p>'
    )
    return cell(width, "2B414A", inner)


def body_cell(width: int, fill: str, text: str, bold: bool = False, br_second: str | None = None) -> str:
    run_pr = "<w:rPr><w:b/></w:rPr>" if bold else ""
    if br_second is None:
        run = f"<w:r>{run_pr}<w:t>{t(text)}</w:t></w:r>"
    else:
        run = f"<w:r>{run_pr}<w:t>{t(text)}</w:t><w:br/><w:t>{t(br_second)}</w:t></w:r>"
    inner = f'<w:p><w:pPr><w:pStyle w:val="Tableentry"/></w:pPr>{run}</w:p>'
    return cell(width, fill, inner)


def table(widths: list[int], headers: list[str], rows: list[list[tuple]]) -> str:
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    header = (
        '<w:tr><w:trPr><w:cantSplit/><w:tblHeader w:val="true"/></w:trPr>'
        + "".join(header_cell(w, h) for w, h in zip(widths, headers))
        + "</w:tr>"
    )
    body = []
    for i, row in enumerate(rows):
        fill = "FFFFFF" if i % 2 == 0 else "F2F5F6"
        cells = []
        for width, spec in zip(widths, row):
            text, bold, second = spec
            cells.append(body_cell(width, fill, text, bold=bold, br_second=second))
        body.append('<w:tr><w:trPr><w:cantSplit/></w:trPr>' + "".join(cells) + "</w:tr>")
    return (
        "<w:tbl><w:tblPr><w:tblW w:type=\"auto\" w:w=\"0\"/><w:jc w:val=\"center\"/>"
        '<w:tblLayout w:type="fixed"/>'
        '<w:tblLook w:firstColumn="1" w:firstRow="1" w:lastColumn="0" w:lastRow="0" '
        'w:noHBand="0" w:noVBand="1" w:val="04A0"/>'
        "<w:tblBorders>"
        '<w:top w:val="single" w:sz="5" w:color="D9D9D9"/>'
        '<w:left w:val="single" w:sz="5" w:color="D9D9D9"/>'
        '<w:bottom w:val="single" w:sz="5" w:color="D9D9D9"/>'
        '<w:right w:val="single" w:sz="5" w:color="D9D9D9"/>'
        '<w:insideH w:val="single" w:sz="5" w:color="D9D9D9"/>'
        '<w:insideV w:val="single" w:sz="5" w:color="D9D9D9"/>'
        "</w:tblBorders>"
        '<w:tblCellMar><w:top w:w="68" w:type="dxa"/><w:bottom w:w="68" w:type="dxa"/>'
        '<w:start w:w="90" w:type="dxa"/><w:end w:w="90" w:type="dxa"/></w:tblCellMar>'
        f"</w:tblPr><w:tblGrid>{grid}</w:tblGrid>{header}{''.join(body)}</w:tbl>"
    )


def hyperlink(rid: str, text: str) -> str:
    return (
        '<w:p><w:pPr><w:pStyle w:val="References"/></w:pPr>'
        f'<w:hyperlink r:id="{rid}"><w:r><w:rPr><w:color w:val="234E64"/>'
        f'<w:u w:val="single"/></w:rPr><w:t>{t(text)}</w:t></w:r></w:hyperlink></w:p>'
    )


def document_xml(spec: dict) -> str:
    assess_rows = [
        [(c, True, None), (proc, False, None), ("[E-ID]", False, "[Result]")]
        for c, proc in spec["criteria"]
    ]
    refs = "".join(hyperlink(f"rId{10 + i}", label) for i, (label, _url) in enumerate(spec["refs"]))
    body = "".join(
        [
            p_style("Title", spec["title"]),
            p_style("Framework", spec["framework"]),
            p_plain(spec["audience"]),
            p_response("Engagement", "[Organization and system]     [Audit or consulting]     [Report ID and version]"),
            p_response("Review period", "[Start and end dates]     Prepared by [name]     Reviewed by [name]"),
            p_style("Heading2", "Scope and decision"),
            p_plain(spec["scope"]),
            p_response("Boundary and criteria", "[Inclusions, exclusions, applicable edition and evidence cutoff]"),
            p_response("Executive conclusion", "[Key result, limitation, decision needed and accountable owner]"),
            p_style("Heading2", "Assessment worksheet"),
            p_plain(
                "Record the evidence ID and result for each applicable criterion. Use supported, gap, not assessed or out of scope. Give a rationale for exclusions."
            ),
            table(
                [2290, 5674, 2002],
                ["Criterion", "Review procedure", "Evidence and result"],
                assess_rows,
            ),
            p_style("Heading2", "Certificate and module inventory"),
            table(
                [2376, 2678, 2333, 2578],
                ["Asset or service", "Issuer or module", "Use and owner", "Lifecycle evidence"],
                [[
                    ("[Asset ID and boundary]", True, None),
                    ("[CA or module ID and version]", False, None),
                    ("[Purpose and custodian]", False, None),
                    ("[Renewal or retirement record]", False, None),
                ]],
            ),
            '<w:p><w:r><w:br w:type="page"/></w:r></w:p>',
            p_style("Heading1", "Evidence and decisions"),
            p_plain(
                "Use approved repository references and sanitized descriptions. Keep source records in their designated evidence system. Repeat the evidence rows and finding or decision blocks as needed."
            ),
            p_style("Heading2", "Evidence register"),
            table(
                [1469, 2880, 2779, 2837],
                ["ID and date", "Source and custodian", "Population and sample", "Criterion and limitation"],
                [[
                    ("[E-01]", True, "[Date]"),
                    ("[Record location, version and owner]", False, None),
                    ("[Period, population, selection and size]", False, None),
                    ("[Criterion, coverage and restriction]", False, None),
                ]],
            ),
            p_style("Heading2", "Finding and management response"),
            p_response("Finding and criterion", "[F-01]   [Expected condition and applicable reference]"),
            p_response("Observed condition", "[Evidence IDs, sample result and any contrary evidence]"),
            p_response("Consequence and priority", "[Affected process, impact, likelihood and rationale]"),
            p_response("Management response", "[Agreed action, owner, due date and residual risk]"),
            p_style("Heading2", "Architecture decision"),
            p_plain(spec["architecture"]),
            p_response("Alternatives considered", "[Option, tradeoff and dependency for each alternative]"),
            p_response("Selected design", "[Decision, rationale, approver and acceptance criteria]"),
            p_style("Heading2", "Action and closure"),
            table(
                [2405, 2232, 3024, 2304],
                ["Action and owner", "Target date and status", "Verification evidence", "Closure approval"],
                [[
                    ("[F-01 / owner]", True, None),
                    ("[Date / status]", False, None),
                    ("[Expected evidence, retest result and E-ID]", False, None),
                    ("[Reviewer / date]", False, None),
                ]],
            ),
            p_response(
                "Report approval",
                "[Name and role]     [Date]     [Open exceptions or next review]",
                extra_ppr='<w:spacing w:before="140"/>',
            ),
            p_style("Heading2", "Primary references"),
            refs,
            '<w:sectPr w:rsidR="00FC693F" w:rsidRPr="0006063C" w:rsidSect="00034616">'
            '<w:footerReference w:type="default" r:id="rId9"/>'
            '<w:pgSz w:w="12240" w:h="15840"/>'
            '<w:pgMar w:top="979" w:right="1138" w:bottom="979" w:left="1138" w:header="720" w:footer="403" w:gutter="0"/>'
            '<w:cols w:space="720"/><w:docGrid w:linePitch="360"/></w:sectPr>',
        ]
    )
    return (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
        '<w:document xmlns:wpc="http://schemas.microsoft.com/office/word/2010/wordprocessingCanvas" '
        'xmlns:mo="http://schemas.microsoft.com/office/mac/office/2008/main" '
        'xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" '
        'xmlns:mv="urn:schemas-microsoft-com:mac:vml" '
        'xmlns:o="urn:schemas-microsoft-com:office:office" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math" '
        'xmlns:v="urn:schemas-microsoft-com:vml" '
        'xmlns:wp14="http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing" '
        'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
        'xmlns:w10="urn:schemas-microsoft-com:office:word" '
        f'xmlns:w="{W_NS}" '
        'xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml" '
        'xmlns:wpg="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup" '
        'xmlns:wpi="http://schemas.microsoft.com/office/word/2010/wordprocessingInk" '
        'xmlns:wne="http://schemas.microsoft.com/office/word/2006/wordml" '
        'xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape" '
        f'mc:Ignorable="w14 wp14"><w:body>{body}</w:body></w:document>'
    )


def core_xml(spec: dict) -> str:
    return (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
        'xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        f"<dc:title>{t(spec['title'])}</dc:title>"
        "<dc:subject>Editable PKI audit and architecture consulting report template</dc:subject>"
        "<dc:creator>FederalKey</dc:creator>"
        f"<cp:keywords>PKI, assessment, architecture, {t(spec['id'])}</cp:keywords>"
        "<dc:description></dc:description><cp:lastModifiedBy/><cp:revision>1</cp:revision>"
        '<dcterms:created xsi:type="dcterms:W3CDTF">2013-12-23T23:15:00Z</dcterms:created>'
        '<dcterms:modified xsi:type="dcterms:W3CDTF">2013-12-23T23:15:00Z</dcterms:modified>'
        "<cp:category/></cp:coreProperties>"
    )


def footer_xml(label: str) -> str:
    return (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
        '<w:ftr xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math" '
        'xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" '
        'xmlns:mo="http://schemas.microsoft.com/office/mac/office/2008/main" '
        'xmlns:mv="urn:schemas-microsoft-com:mac:vml" '
        'xmlns:o="urn:schemas-microsoft-com:office:office" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:v="urn:schemas-microsoft-com:vml" '
        'xmlns:w10="urn:schemas-microsoft-com:office:word" '
        'xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml" '
        f'xmlns:w="{W_NS}" '
        'xmlns:wne="http://schemas.microsoft.com/office/word/2006/wordml" '
        'xmlns:wp14="http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing" '
        'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
        'xmlns:wpc="http://schemas.microsoft.com/office/word/2010/wordprocessingCanvas" '
        'xmlns:wpg="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup" '
        'xmlns:wpi="http://schemas.microsoft.com/office/word/2010/wordprocessingInk" '
        'xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape" '
        'mc:Ignorable="w14 wp14"><w:p><w:pPr><w:pStyle w:val="Footer"/><w:jc w:val="right"/></w:pPr>'
        f'<w:r><w:rPr><w:sz w:val="18"/></w:rPr><w:t xml:space="preserve">FederalKey   /   {t(label)}   /   </w:t></w:r>'
        '<w:fldSimple w:instr="PAGE"/></w:p></w:ftr>'
    )


def rels_xml(urls: list[str]) -> str:
    links = "".join(
        f'<Relationship Id="rId{10 + i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="{t(url)}" TargetMode="External"/>'
        for i, url in enumerate(urls)
    )
    return (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        '<Relationship Id="rId4" Type="http://schemas.microsoft.com/office/2007/relationships/stylesWithEffects" Target="stylesWithEffects.xml"/>'
        '<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/>'
        '<Relationship Id="rId6" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/webSettings" Target="webSettings.xml"/>'
        '<Relationship Id="rId7" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/fontTable" Target="fontTable.xml"/>'
        '<Relationship Id="rId8" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="theme/theme1.xml"/>'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/customXml" Target="../customXml/item1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/>'
        '<Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>'
        f"{links}</Relationships>"
    )


TEMPLATES = [
    {
        "id": "ada",
        "file": "ada.docx",
        "footer": "ADA",
        "title": "ADA and WCAG 2.1 AA digital accessibility review",
        "framework": "ADA Title III • WCAG 2.1 Level AA • Section 508 where the engagement requires it",
        "audience": "For the accessibility lead, product owner and identity team, document how public digital services, authentication and certificate-backed sessions remain usable with assistive technology.",
        "scope": "Identify the public websites, applications, kiosks and authentication flows in scope, including smart-card or certificate sign-in. Record the WCAG edition, applicable ADA or Section 508 overlay, and the assistive technologies used during the review.",
        "criteria": [
            (
                "Perceivable content • WCAG 1.x",
                "Sample key pages and authenticated views. Record text alternatives, contrast, reflow and captions against the approved WCAG 2.1 AA checklist.",
            ),
            (
                "Operable authentication • WCAG 2.x",
                "Exercise keyboard, timeout and error recovery on sign-in, including smart-card or certificate prompts. Record traps, timing and an alternative path.",
            ),
            (
                "Understandable status • WCAG 3.x",
                "Review labels, instructions and error messages for enrollment, revocation and session expiry. Record language, consistency and recovery guidance.",
            ),
            (
                "Robust assistive support • WCAG 4.x",
                "Inspect name, role and value for custom widgets used by identity, document download and audit-log viewers. Record the assistive technology and browser pair.",
            ),
        ],
        "architecture": "Select how certificate or smart-card sign-in will remain operable with a keyboard and screen reader. Record the fallback authenticator, timeout owner and evidence needed to approve the design.",
        "refs": [
            ("ADA.gov information and technical assistance", "https://www.ada.gov/"),
            ("WCAG 2.1 W3C Recommendation", "https://www.w3.org/TR/WCAG21/"),
        ],
    },
    {
        "id": "fsma",
        "file": "fsma.docx",
        "footer": "FSMA",
        "title": "FSMA food defense and traceability review",
        "framework": "FDA Food Safety Modernization Act • 21 CFR Part 121 and 21 CFR Part 1, Subpart S",
        "audience": "For food safety, facility security and operations owners, document how physical and virtual smart cards, PKI and audit logs support Food Defense, Rule 204 traceability and OT access.",
        "scope": "Identify the FDA-registered facilities, foods on the Food Traceability List if applicable, Food Defense plan, cold-chain telemetry and certificate authorities that protect facility and system access. Record the FSMA rules and editions in force during the review period.",
        "criteria": [
            (
                "Food Defense plan • 21 CFR 121",
                "Trace one actionable process step to the Food Defense plan. Record authorized access, monitoring, corrective action and the owner of the vulnerability assessment.",
            ),
            (
                "Facility and system access",
                "Compare approved enrollment and revocation records for physical and virtual smart cards with current facility and application access. Record approval and deactivation dates.",
            ),
            (
                "Traceability records • Rule 204",
                "Select one lot or shipment and inspect key data elements, critical tracking events and the traceability plan. Record retention, retrieval time and PKI or integrity evidence.",
            ),
            (
                "OT and cold-chain telemetry",
                "Review how sensors, historians and remote access authenticate. Record certificate ownership, time source, log review and the response to a telemetry integrity gap.",
            ),
        ],
        "architecture": "Select how facility credentials and traceability events will be issued, renewed and audited without interrupting production or cold-chain release. Record the emergency access owner and evidence needed to approve the design.",
        "refs": [
            ("FDA Food Safety Modernization Act", "https://www.fda.gov/food/food-safety-modernization-act-fsma"),
            ("FSMA Final Rule on Food Traceability", "https://www.fda.gov/food/food-safety-modernization-act-fsma/fsma-final-rule-requirements-additional-traceability-records-certain-foods"),
        ],
    },
    {
        "id": "haccp",
        "file": "haccp.docx",
        "footer": "HACCP",
        "title": "HACCP food production and cold-chain review",
        "framework": "Hazard Analysis and Critical Control Points • Codex principles • 21 CFR 123 or 9 CFR 417 where applicable",
        "audience": "For the HACCP team, production supervisors and quality assurance, document how identity, monitoring records and cold-chain controls support hazard analysis and critical control points.",
        "scope": "Identify the product, process flow, hazard analysis, CCPs, prerequisite programs and cold-chain steps in scope. Name the systems that record monitoring, corrective action and verification, including who may sign or amend those records.",
        "criteria": [
            (
                "Hazard analysis",
                "Trace one product flow from receiving to shipping. Record biological, chemical and physical hazards, the justification for CCP selection and the approving HACCP team member.",
            ),
            (
                "CCP monitoring",
                "Inspect a sample of monitoring records for a selected CCP. Record the critical limit, frequency, device identity, time source and the credential of the person who recorded the result.",
            ),
            (
                "Corrective action",
                "Select one deviation or reconstruct a tabletop. Record product hold, cause, disposition, authorized release and the link to the original monitoring evidence.",
            ),
            (
                "Verification and cold chain",
                "Review calibration, record review and cold-chain temperature evidence. Record certificate or device identity for sensors, exception handling and the independent verifier.",
            ),
        ],
        "architecture": "Select how CCP records and cold-chain telemetry will be attributed, retained and recovered if a recorder or credential fails. Record the hold-and-release owner and evidence needed to approve the design.",
        "refs": [
            ("FDA HACCP principles and application guidelines", "https://www.fda.gov/food/hazard-analysis-critical-control-point-haccp/haccp-principles-application-guidelines"),
            ("Codex Alimentarius HACCP annex", "https://www.fao.org/fao-who-codexalimentarius/codex-texts/codes-of-practice/en/"),
        ],
    },
    {
        "id": "iso-22000",
        "file": "iso-22000.docx",
        "footer": "ISO-22000",
        "title": "ISO 22000 food safety management system review",
        "framework": "ISO 22000:2018 Food safety management systems • requirements for any organization in the food chain",
        "audience": "For the food safety team leader and top management, document how the FSMS, prerequisite programs, traceability and access controls produce reliable food-safety evidence.",
        "scope": "Identify the FSMS boundary, interested parties, products, processes, outsourced activities and certificate authorities that protect food-safety records. Record the ISO 22000 edition, statutory overlay and evidence cutoff.",
        "criteria": [
            (
                "FSMS boundary • clause 4",
                "Compare the documented FSMS scope with sites, products and processes actually operated. Record exclusions, interested parties and the owner of the scope statement.",
            ),
            (
                "Hazard control • clause 8",
                "Trace one significant hazard through PRPs, OPRPs or CCPs. Record validation, monitoring, verification and the identity of the food safety team leader.",
            ),
            (
                "Traceability • clause 8.3",
                "Select one lot and reconstruct identification, status and disposition. Record system access, record integrity and the time needed to retrieve the chain.",
            ),
            (
                "Evaluation and improvement • clauses 9 and 10",
                "Review internal audit, management review and corrective action for a food-safety nonconformity. Record evidence of effectiveness and residual risk.",
            ),
        ],
        "architecture": "Select how FSMS records, laboratory results and access credentials will be controlled across sites and cold-chain partners. Record the documented-information owner and evidence needed to approve the design.",
        "refs": [
            ("ISO 22000 food safety management", "https://www.iso.org/iso-22000-food-safety-management.html"),
            ("ISO 22000:2018 standard page", "https://www.iso.org/standard/65464.html"),
        ],
    },
    {
        "id": "gfsi",
        "file": "gfsi.docx",
        "footer": "GFSI",
        "title": "GFSI benchmarked scheme certification review",
        "framework": "GFSI Benchmarked Schemes • SQF, BRCGS and FSSC 22000",
        "audience": "For certification, quality and site security owners, document how one GFSI-benchmarked scheme uses identity, traceability and audit evidence across SQF, BRCGS or FSSC 22000.",
        "scope": "Identify the chosen scheme and edition, certified sites, products, unannounced-audit readiness, food-defense or site-security requirements, and the systems that hold certification evidence. Record whether SQF, BRCGS, FSSC 22000 or a combination is in scope.",
        "criteria": [
            (
                "Scheme scope and certification",
                "Compare the certificate, audit report and statement of applicability with current products and sites. Record the scheme edition, certification body and open non-conformities.",
            ),
            (
                "Food safety system fundamentals",
                "Trace HACCP or hazard-control evidence required by the selected scheme. Record CCP or OPRP monitoring, verification and management commitment.",
            ),
            (
                "Site security and access",
                "Review food defense, site security and authorized access to production and storage. Record smart-card or equivalent credentials, visitor control and incident records.",
            ),
            (
                "Traceability, recall and authenticity",
                "Exercise or inspect a traceability or mock-recall record. Record mass-balance, customer notification ownership and integrity of electronic evidence.",
            ),
        ],
        "architecture": "Select how certification evidence, access credentials and recall records will stay consistent if the site holds more than one GFSI-benchmarked scheme. Record the scheme owner and evidence needed to approve the design.",
        "refs": [
            ("GFSI benchmarking and recognised schemes", "https://mygfsi.com/"),
            ("FSSC 22000 scheme documents", "https://www.fssc.com/schemes/fssc-22000/documents/"),
        ],
    },
]


def write_docx(spec: dict, shell_entries: list[tuple[zipfile.ZipInfo, bytes]]) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    target = OUT_DIR / spec["file"]
    replacements = {
        "word/document.xml": document_xml(spec).encode("utf-8"),
        "docProps/core.xml": core_xml(spec).encode("utf-8"),
        "word/footer1.xml": footer_xml(spec["footer"]).encode("utf-8"),
        "word/_rels/document.xml.rels": rels_xml([url for _label, url in spec["refs"]]).encode("utf-8"),
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as out:
        for info, original in shell_entries:
            cloned = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
            cloned.compress_type = zipfile.ZIP_DEFLATED
            cloned.external_attr = info.external_attr
            out.writestr(cloned, replacements.get(info.filename, original))
    target.write_bytes(buffer.getvalue())
    print(f"wrote {target.relative_to(ROOT)} ({target.stat().st_size} bytes)")


def main() -> None:
    if not SHELL.exists():
        raise SystemExit(f"missing shell template: {SHELL}")
    with zipfile.ZipFile(SHELL) as shell:
        entries = [(info, shell.read(info.filename)) for info in shell.infolist()]
        for spec in TEMPLATES:
            write_docx(spec, entries)


if __name__ == "__main__":
    main()
